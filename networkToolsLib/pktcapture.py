# -*- coding: utf-8 -*-
# Captura de pacotes guiada com o pktmon do Windows (sem Npcap, sem driver).
#
# Este modulo NAO depende do NVDA nem de outros modulos do complemento (so da
# biblioteca padrao), como o lanspeed.py: assim ele roda sozinho no Prompt de
# Comando (python pktcapture.py selftest | analyze ARQUIVO.txt) e pode ser
# testado fora do NVDA. Quem executa o script elevado (UAC) e injetado pelo
# plugin como "runner"; sozinho, ele assume um prompt ja elevado.
#
# Como funciona:
#   1. build_script() monta UM script PowerShell que, ja elevado, limpa os
#      filtros, adiciona o filtro pedido, inicia o pktmon, espera o tempo (ou
#      um arquivo "stop"), PARA, remove os filtros e converte o .etl para
#      texto (.txt) e para .pcapng (normal e so de descartes). Tudo num unico
#      pedido de permissao. O "finally" garante parar e limpar mesmo com erro.
#   2. analyze_file() le o .txt em fluxo, linha a linha. O texto do pktmon tem
#      rotulos TRADUZIDOS para o idioma do Windows ("Descarte", "Direccion"),
#      entao nada aqui depende deles: usa so as chaves tecnicas em ingles
#      (PktGroupId, DropReason), os valores Tx/Rx e a linha de resumo no
#      formato tcpdump que vem logo abaixo de cada pacote.
#   3. O pktmon registra o MESMO pacote em cada componente por onde ele passa
#      (cerca de 15 copias). As copias identicas dentro de poucos
#      milissegundos viram um pacote so; uma repeticao bem depois e uma
#      retransmissao de verdade.
#   4. render_tabs() devolve os textos das 4 abas do resultado.

import base64
import collections
import datetime
import io
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

try:
	import addonHandler
	addonHandler.initTranslation()
except Exception:
	# Teste isolado fora da NVDA: "_" so devolve o texto.
	def _(texto):
		return texto

MAX_SECS = 60
DEFAULT_SECS = 15
DEFAULT_PKT_SIZE = 128        # bytes por pacote (padrao do pktmon): cabecalhos e o comeco dos dados
# Sem --file-size de proposito: com ele em 64 MB o pktmon descartava parte dos pacotes ENVIADOS
# (medido: 70 pedidos de ping gravados contra 210 com o tamanho padrao, 30 contra 50 linhas do DNS).
# Deixar o pktmon usar o tamanho dele (circular) grava tudo; 128 bytes por pacote em ate 60 s e pouco.
DEFAULT_MAX_LISTED = 5000     # linhas da aba "Pacotes"
MAX_EVENTS = 2000000          # eventos analisados no maximo (depois disso o resumo e parcial)
DEDUP_NS = 5000000            # copias do mesmo pacote dentro de 5 ms sao um pacote so
DNS_SLOW_MS = 500
# Nomes de servico das portas mais comuns (siglas de protocolo: nao se traduzem).
SERVICES = {
	20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP",
	80: "HTTP", 88: "Kerberos", 110: "POP3", 111: "RPC", 123: "NTP", 135: "RPC", 137: "NetBIOS", 138: "NetBIOS",
	139: "NetBIOS", 143: "IMAP", 161: "SNMP", 162: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
	514: "Syslog", 587: "SMTP", 636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1433: "SQL Server", 1900: "SSDP",
	3306: "MySQL", 3389: "RDP", 5040: "Windows", 5060: "SIP", 5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL",
	5900: "VNC", 8080: "HTTP", 8443: "HTTPS",
}


def service_name(*portas):
	"""Nome do primeiro servico conhecido entre as portas dadas (a remota primeiro), ou ''."""
	for p in portas:
		if p in SERVICES:
			return SERVICES[p]
	return ""


PROTOCOLS = {"TCP": "TCP", "UDP": "UDP", "ICMP": "ICMP", "ICMPV6": "ICMPv6"}

# ---------------------------------------------------------------------------
# Parametros
# ---------------------------------------------------------------------------


TCP_FLAGS = ("", "SYN", "SYN ACK", "FIN", "RST", "PSH", "URG")
ETHERTYPES = ("", "IPv4", "IPv6", "ARP")
_RX_MAC = re.compile(r"^[0-9A-Fa-f]{2}([-:])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}$")


def _ip_ok(ip):
	if not ip or "%" in ip:
		return None
	try:
		return str(ipaddress.ip_network(ip, strict=False)) if "/" in ip else str(ipaddress.ip_address(ip))
	except ValueError:
		return None


def validate(ip, port, proto, secs, extra=None):
	"""Confere os campos digitados. Devolve (parametros, None) ou (None,
	campo_com_erro), onde campo e "ip", "port", "proto" ou "secs". IP e
	porta vazios = sem filtro. So passam valores que viram argumentos
	seguros do pktmon (endereco valido, numero, nome conhecido)."""
	ip = (ip or "").strip()
	port = (port or "").strip()
	proto = (proto or "").strip().upper()
	secs = str(secs if secs is not None else "").strip()
	ex = {k: str(v or "").strip() for k, v in (extra or {}).items()}
	ipn = None
	if ip:
		if "%" in ip:
			return None, "ip"
		try:
			ipn = str(ipaddress.ip_network(ip, strict=False)) if "/" in ip else str(ipaddress.ip_address(ip))
		except ValueError:
			return None, "ip"
	portn = None
	if port:
		if not (port.isascii() and port.isdigit() and 1 <= int(port) <= 65535):
			return None, "port"
		portn = int(port)
	protn = None
	if proto:
		protn = PROTOCOLS.get(proto)
		if protn is None:
			return None, "proto"
	if portn is not None and protn in ("ICMP", "ICMPv6"):
		return None, "port"
	if not (secs.isascii() and secs.isdigit() and 1 <= int(secs) <= MAX_SECS):
		return None, "secs"
	# filtros avancados (todos opcionais): 2o IP/porta, MAC, flags TCP, VLAN e tipo de quadro
	ip2 = port2 = mac = vlan = None
	if ex.get("ip2"):
		ip2 = _ip_ok(ex["ip2"])
		if ip2 is None or not ipn:
			return None, "ip2"
	if ex.get("port2"):
		p2 = ex["port2"]
		if not (p2.isascii() and p2.isdigit() and 1 <= int(p2) <= 65535) or portn is None:
			return None, "port2"
		port2 = int(p2)
	if ex.get("mac"):
		if not _RX_MAC.match(ex["mac"]):
			return None, "mac"
		mac = ex["mac"].replace(":", "-").upper()
	flags = ex.get("flags", "").upper()
	if flags:
		if flags not in TCP_FLAGS or protn not in (None, "TCP"):
			return None, "flags"
		protn = "TCP"
	if ex.get("vlan"):
		v = ex["vlan"]
		if not (v.isascii() and v.isdigit() and 1 <= int(v) <= 4094):
			return None, "vlan"
		vlan = int(v)
	ether = ex.get("ether", "")
	if ether:
		ether = {"IPV4": "IPv4", "IPV6": "IPv6", "ARP": "ARP"}.get(ether.upper())
		if ether is None:
			return None, "ether"
		if ether == "ARP" and (ipn or portn is not None or protn or flags):
			return None, "ether"
	return {"ip": ipn, "port": portn, "proto": protn, "secs": int(secs), "ip2": ip2, "port2": port2,
		"mac": mac, "flags": flags or None, "vlan": vlan, "ether": ether or None}, None


def filter_args(params):
	"""Argumentos de "pktmon filter add" (lista vazia = sem filtro). Todas as
	condicoes de um filtro valem juntas (E)."""
	args = []
	if params.get("mac"):
		args += ["-m", params["mac"]]
	if params.get("vlan"):
		args += ["-v", str(params["vlan"])]
	if params.get("ether"):
		args += ["-d", params["ether"]]
	if params.get("ip"):
		args += ["-i", params["ip"]] + ([params["ip2"]] if params.get("ip2") else [])
	if params.get("proto"):
		args += ["-t", params["proto"]] + (params["flags"].split() if params.get("flags") else [])
	if params.get("port"):
		args += ["-p", str(params["port"])] + ([str(params["port2"])] if params.get("port2") else [])
	return ["filter", "add", "nt_captura"] + args if args else []


def pktmon_path():
	"""Caminho do pktmon.exe, ou None se este Windows nao o tem. Um Python de
	32 bits num Windows de 64 enxerga System32 redirecionado: la o pktmon vem
	por "Sysnative"."""
	raiz = os.environ.get("SystemRoot") or os.environ.get("windir")
	if not raiz:
		return None
	for sub in ("System32", "Sysnative"):
		cand = os.path.join(raiz, sub, "pktmon.exe")
		if os.path.isfile(cand):
			return cand
	return None


def pktmon_available():
	return pktmon_path() is not None


# ---------------------------------------------------------------------------
# Script elevado
# ---------------------------------------------------------------------------


def _q(valor):
	"""Texto como literal entre aspas simples do PowerShell (as aspas
	tipograficas tambem valem como aspas simples para ele: todas dobradas)."""
	v = str(valor)
	for ch in "'\u2018\u2019\u201a\u201b":
		v = v.replace(ch, ch * 2)
	return "'" + v + "'"


_RX_SID = re.compile(r"^S-1-\d+(?:-\d+)+$")


def current_user_sid():
	"""SID de quem esta rodando o NVDA (processo SEM elevacao), ou None. O
	script elevado cria os arquivos com dono "Administradores" e o processo
	comum fica sem permissao de le-los: o script devolve o acesso a este SID."""
	try:
		p = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, timeout=10,
			stdin=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
		campos = (p.stdout or b"").decode("utf-8", errors="replace").strip().replace('"', "").split(",")
		sid = campos[-1].strip()
		return sid if _RX_SID.match(sid) else None
	except Exception:
		return None


def build_script(params, workdir, full_packet=False, user_sid=None):
	"""Corpo do script PowerShell (elevado). Termina deixando $rc (0 = ok, 11 =
	o pktmon nao iniciou, 12 = filtro recusado) e $out (texto de erro).
	Cria em workdir: ready (capturando agora), c.etl, c.txt, c.pcapng e
	d.pcapng (so descartes). O arquivo "stop" em workdir encerra antes."""
	pkt = 0 if full_packet else DEFAULT_PKT_SIZE
	filtro = filter_args(params)
	L = [
		"$ErrorActionPreference = 'Continue'",
		"$pk = Join-Path $env:windir 'System32\\pktmon.exe'",
		"if (-not [Environment]::Is64BitProcess) { $sn = Join-Path $env:windir 'Sysnative\\pktmon.exe'; if (Test-Path $sn) { $pk = $sn } }",
		"$d = " + _q(workdir),
		"$etl = Join-Path $d 'c.etl'; $txt = Join-Path $d 'c.txt'; $pcap = Join-Path $d 'c.pcapng'; $drp = Join-Path $d 'd.pcapng'",
		"$stp = Join-Path $d 'stop'; $rdy = Join-Path $d 'ready'",
		"$rc = 0; $out = ''; $go = $true; $on = $false",
		"& $pk filter remove 2>&1 | Out-Null",
	]
	if filtro:
		L.append("$o = (& $pk " + " ".join(_q(a) for a in filtro) +
			" 2>&1 | Out-String); if ($LASTEXITCODE -ne 0) { $rc = 12; $out = $o; $go = $false }")
	L.append("if ($go) { $o = (& $pk start --capture --comp all --pkt-size %d --file-name $etl --log-mode circular 2>&1 | Out-String); "
		"if ($LASTEXITCODE -ne 0) { $rc = 11; $out = $o; $go = $false } else { $on = $true } }" % pkt)
	L += [
		"if ($on) {",
		"  try {",
		"    New-Item -ItemType File -Path $rdy -Force | Out-Null",
		"    $end = (Get-Date).AddSeconds(%d)" % int(params["secs"]),
		"    while ((Get-Date) -lt $end -and -not (Test-Path $stp)) { Start-Sleep -Milliseconds 150 }",
		"  } finally {",
		"    & $pk stop 2>&1 | Out-Null",
		"  }",
		"}",
		"& $pk filter remove 2>&1 | Out-Null",
		"if ($on) {",
		"  & $pk etl2txt $etl --out $txt 2>&1 | Out-Null",
		"  & $pk etl2pcap $etl --out $pcap 2>&1 | Out-Null",
		"  & $pk etl2pcap $etl --out $drp --drop-only 2>&1 | Out-Null",
		"}",
	]
	if user_sid and _RX_SID.match(user_sid):
		# devolve o acesso aos arquivos criados pelo processo elevado
		L.append("& icacls $d /grant ('*%s:(OI)(CI)F') /T /C 2>&1 | Out-Null" % user_sid)
	return "\n".join(L)


def local_runner(corpo, timeout):
	"""Runner para quando este modulo roda sozinho num prompt JA elevado:
	executa o script direto no PowerShell. Devolve (rc, texto)."""
	raiz = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
	exe = os.path.join(raiz, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	script = corpo + "\nWrite-Output $out\nexit $rc"
	cod = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
	try:
		p = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-EncodedCommand", cod],
			capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
	except subprocess.TimeoutExpired:
		return None, "timeout"
	except OSError as e:
		return None, str(e)
	return p.returncode, (p.stdout or b"").decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Leitura do texto do pktmon
# ---------------------------------------------------------------------------

_RX_HEADER = re.compile(
	r"^\[\d+\]\S*?::(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)\.(\d{1,9}) \[Microsoft-Windows-PktMon\] (.*)$")
_RX_DIR = re.compile(r":\s*(Tx|Rx)\s*,")
_RX_DROPREASON = re.compile(r"DropReason:\s*(.*?)\s*(?:,\s*DropLocation:|$)")
# tipo do quadro quando nao ha IP (ex.: "ethertype ARP (0x0806)"): independe do idioma do Windows
_RX_TIPO_QUADRO = re.compile(r"ethertype\s+(.+?)\s*\(0x", re.I)
_RX_ETHERTYPE = re.compile(r"ethertype (?:IPv4|IPv6) \(0x[0-9a-fA-F]+\), length \d+: (.*)$")
_RX_DROPTXT = re.compile(r":ip6?: (\S+ > \S+: .*)$")
_RX_ENDPOINTS = re.compile(r"^(\S+) > (\S+): (.*)$")
_RX_TCP = re.compile(r"^Flags \[([^\]]*)\](.*)$")
_RX_SEQ = re.compile(r"\bseq (\d+)(?::(\d+))?")
_RX_LEN_END = re.compile(r"\blength (\d+)\s*$")
_RX_WIN = re.compile(r"\bwin (\d+)")
_RX_DNS_Q = re.compile(r"^(\d+)[+*%|\-]*\s+([A-Za-z0-9]+)\?\s+(\S+)\s+\((\d+)\)\s*$")
_RX_DNS_R = re.compile(r"^(\d+)[+*%|\-]*\s+(?:([A-Za-z]+)\s+)?(\d+)/(\d+)/(\d+)\s*(.*?)\s*(?:\((\d+)\))?\s*$")
_RX_ICMP_ECHO = re.compile(r"^ICMP6?,?\s+echo (request|reply), id (\d+), seq (\d+)")
_RX_UDP = re.compile(r"^UDP, length (\d+)")

_FLAG_NAMES = (("S", "SYN"), ("F", "FIN"), ("R", "RST"), ("P", "PSH"), ("U", "URG"),
	(".", "ACK"), ("E", "ECE"), ("W", "CWR"))
_ORD_CACHE = {}


def _t_ns(y, mo, d, h, mi, s, frac):
	chave = (y, mo, d)
	o = _ORD_CACHE.get(chave)
	if o is None:
		o = _ORD_CACHE[chave] = datetime.date(int(y), int(mo), int(d)).toordinal()
	return ((o * 86400 + int(h) * 3600 + int(mi) * 60 + int(s)) * 1000000000) + int((frac + "000000000")[:9])


def fmt_time(t_ns):
	seg = (t_ns // 1000000000) % 86400
	return "%02d:%02d:%02d.%03d" % (seg // 3600, (seg // 60) % 60, seg % 60, (t_ns // 1000000) % 1000)


_RX_RESP_IP = re.compile(r"\b(?:AAAA|A)\s+([0-9A-Fa-f:.]+)")
_RX_RESP_PTR = re.compile(r"\bPTR\s+([^\s,]+)")


def _ip_do_ptr(nome):
	"""'1.1.1.1.in-addr.arpa.' -> '1.1.1.1'; nome de ip6.arpa -> IPv6; senao None."""
	n = nome.lower().rstrip(".")
	try:
		if n.endswith(".in-addr.arpa"):
			partes = n[:-len(".in-addr.arpa")].split(".")
			return str(ipaddress.ip_address(".".join(reversed(partes)))) if len(partes) == 4 else None
		if n.endswith(".ip6.arpa"):
			nib = n[:-len(".ip6.arpa")].split(".")
			if len(nib) != 32:
				return None
			h = "".join(reversed(nib))
			return str(ipaddress.ip_address(":".join(h[i:i + 4] for i in range(0, 32, 4))))
	except ValueError:
		return None
	return None


def split_endpoint(tok):
	"""'10.0.0.5.443' -> ('10.0.0.5', 443); '10.0.0.5' -> ('10.0.0.5', None);
	'2606:4700::1.443' -> ('2606:4700::1', 443)."""
	if ":" in tok:
		if "." in tok:
			host, _p, porta = tok.rpartition(".")
			if porta.isdigit():
				return host, int(porta)
		return tok, None
	partes = tok.split(".")
	if len(partes) == 5 and partes[4].isdigit():
		return ".".join(partes[:4]), int(partes[4])
	return tok, None


def _drop_ends(d):
	"""(origem, destino) de um descarte. Sem IP (ex.: ARP) vira ("-", tipo do quadro)."""
	if d.get("src"):
		return d["src"], d.get("dst") or "?"
	return "-", d.get("kind") or _("sem endereço IP")


def fmt_ep(host, port):
	if port is None:
		return host
	return "[%s]:%d" % (host, port) if ":" in host else "%s:%d" % (host, port)


def flag_names(flags):
	"""'S.' -> 'SYN+ACK'; '.' -> 'ACK'; 'none' -> 'NULL'."""
	nomes = [nome for letra, nome in _FLAG_NAMES if letra in flags]
	return "+".join(nomes) if nomes else "NULL"


def classify(texto, sp, dp):
	"""Interpreta o resto da linha tcpdump (depois de 'origem > destino: ')."""
	m = _RX_TCP.match(texto)
	if m:
		flags, resto = m.group(1), m.group(2)
		ms = _RX_SEQ.search(resto)
		ml = _RX_LEN_END.search(resto)
		mw = _RX_WIN.search(resto)
		return {"proto": "TCP", "kind": "tcp", "flags": flags,
			"seq": ms.group(1) if ms else None, "win": int(mw.group(1)) if mw else None,
			"payload": int(ml.group(1)) if ml else 0}
	if dp == 53 or sp == 53:
		if dp == 53:
			m = _RX_DNS_Q.match(texto)
			if m:
				return {"proto": "DNS", "kind": "dns_q", "id": m.group(1), "qtype": m.group(2),
					"name": m.group(3), "payload": int(m.group(4))}
		if sp == 53:
			m = _RX_DNS_R.match(texto)
			if m:
				return {"proto": "DNS", "kind": "dns_r", "id": m.group(1), "rcode": m.group(2),
					"answers": int(m.group(3)), "rest": m.group(6),
					"payload": int(m.group(7)) if m.group(7) else 0}
	m = _RX_ICMP_ECHO.match(texto)
	if m:
		ml = _RX_LEN_END.search(texto)
		return {"proto": "ICMP", "kind": "icmp_" + ("req" if m.group(1) == "request" else "rep"),
			"id": m.group(2), "seq": m.group(3), "payload": 0, "plen": int(ml.group(1)) if ml else None}
	if texto.startswith("ICMP"):
		baixo = texto.lower()
		erro = "unreachable" in baixo or "time exceeded" in baixo or "redirect" in baixo
		return {"proto": "ICMP", "kind": "icmp_err" if erro else "icmp", "text": texto, "payload": 0}
	if sp is not None:
		m = _RX_UDP.match(texto)
		return {"proto": "UDP", "kind": "udp", "payload": int(m.group(1)) if m else 0}
	return {"proto": "OUTRO", "kind": "other", "text": texto, "payload": 0}


def open_text(path):
	"""Abre o .txt do pktmon detectando a codificacao (BOM, UTF-16 sem BOM,
	UTF-8 e, por ultimo, cp1252). Nunca falha por byte invalido."""
	with open(path, "rb") as f:
		cab = f.read(1 << 20)
	if cab.startswith((b"\xff\xfe", b"\xfe\xff")):
		enc = "utf-16"
	elif cab.startswith(b"\xef\xbb\xbf"):
		enc = "utf-8-sig"
	elif b"\x00" in cab[:200]:
		enc = "utf-16-le"
	else:
		enc = "utf-8"
		try:
			import codecs
			codecs.getincrementaldecoder("utf-8")().decode(cab, final=False)
		except UnicodeDecodeError:
			enc = "cp1252"
	return io.open(path, "r", encoding=enc, errors="replace")


# ---------------------------------------------------------------------------
# Analise
# ---------------------------------------------------------------------------


# Os pings do Monitor de Conexao levam 16 bytes de dados (length 24 no texto do
# pktmon); o ping.exe do Windows leva 32 (length 40). So isso os distingue.
MONITOR_PLEN = 24


def _flag_texto(flags):
	"""Bandeiras TCP em palavras (SYN sozinho = pedido de conexao, etc.)."""
	if "R" in flags:
		return _("reinício forçado (RST)")
	if "S" in flags:
		return _("resposta de conexão (SYN+ACK)") if "." in flags else _("pedido de conexão (SYN)")
	if "F" in flags:
		return _("encerramento (FIN)")
	return flag_names(flags)


def _detalhe_tabela(info):
	kind = info["kind"]
	if kind == "tcp":
		return _("{flags}, {n} bytes de dados").format(flags=_flag_texto(info["flags"]), n=info["payload"])
	if kind == "dns_q":
		return _("consulta {tipo} {nome}").format(tipo=info["qtype"], nome=info["name"])
	if kind == "dns_r":
		return _("resposta DNS {id}").format(id=info["id"])
	if kind == "icmp_req":
		return _("ping, pedido, sequência {seq}").format(seq=info["seq"])
	if kind == "icmp_rep":
		return _("ping, resposta, sequência {seq}").format(seq=info["seq"])
	if kind == "udp":
		return _("{n} bytes de dados").format(n=info["payload"])
	return info.get("text", "")[:100]


class Analysis:
	def __init__(self, max_listed=DEFAULT_MAX_LISTED):
		self.max_listed = max_listed
		self.events = 0          # eventos de pacote lidos (com copias)
		self.total = 0           # pacotes distintos
		self.tx = 0
		self.rx = 0
		self.bytes = 0
		self.protos = collections.Counter()
		self.convs = collections.OrderedDict()
		self.listed = []         # (t_ns, texto ou registro de descarte)
		self.unlisted = 0
		self.drop_events = 0
		self.drops = []
		self.syns = {}
		self.rsts = []
		self.retrans = collections.Counter()
		self.queries = collections.OrderedDict()
		self.pings = collections.OrderedDict()
		self.icmp_errors = []
		self.partial = False
		self.skipped = 0
		self.first_error = None
		self.prows = []          # (t_ns, [colunas], e_do_monitor) - linhas da tabela de pacotes
		self.orphan_dns = []     # respostas DNS cujo pedido o pktmon nao registrou
		self.orphan_pings = []   # respostas de ping cujo pedido o pktmon nao registrou
		self.first_ns = None
		self.last_ns = None
		self.hosts = {}          # ip remoto -> [pacotes, bytes de dados] (nos dois sentidos)
		self.seconds = {}        # segundo (epoch) -> [pacotes, bytes de dados]
		self._seen = {}
		self._tcpseen = set()
		self._dropseen = {}

	# --- entrada de eventos ---

	def _event(self, t_ns, direction, razao, tab):
		try:
			self._event_inner(t_ns, direction, razao, tab)
		except Exception as e:
			# uma linha estranha nao pode derrubar a analise inteira
			self.skipped += 1
			if self.first_error is None:
				self.first_error = "%s: %s" % (type(e).__name__, e)

	def _event_inner(self, t_ns, direction, razao, tab):
		self.events += 1
		if self.first_ns is None or t_ns < self.first_ns:
			self.first_ns = t_ns
		if self.last_ns is None or t_ns > self.last_ns:
			self.last_ns = t_ns
		inner = None
		if tab:
			m = _RX_ETHERTYPE.search(tab)
			if m:
				inner = m.group(1)
			else:
				m = _RX_DROPTXT.search(tab)
				if m:
					inner = m.group(1)
		if razao is not None:
			self._drop(t_ns, direction, razao, inner, tab)
			return
		if inner is None:
			return
		em = _RX_ENDPOINTS.match(inner)
		if not em:
			return
		src_tok, dst_tok, texto = em.groups()
		chave = (direction, src_tok, dst_tok, texto)
		antes = self._seen.get(chave)
		if antes is not None and abs(t_ns - antes) < DEDUP_NS:
			return    # copia do mesmo pacote em outro componente
		self._seen[chave] = t_ns
		if len(self._seen) > 60000:
			corte = t_ns - 2000000000
			self._seen = {k: v for k, v in self._seen.items() if v >= corte}
		self._packet(t_ns, direction, src_tok, dst_tok, texto)

	def _packet(self, t_ns, direction, src_tok, dst_tok, texto):
		sh, sp = split_endpoint(src_tok)
		dh, dp = split_endpoint(dst_tok)
		info = classify(texto, sp, dp)
		proto = info["proto"]
		kind = info["kind"]
		self.total += 1
		if direction == "Tx":
			self.tx += 1
		else:
			self.rx += 1
		self.bytes += info["payload"]
		self.protos[proto] += 1
		rem = dh if direction == "Tx" else sh
		if rem and (rem in self.hosts or len(self.hosts) < 5000):
			h = self.hosts.setdefault(rem, [0, 0])
			h[0] += 1
			h[1] += info["payload"]
		sg = self.seconds.setdefault(t_ns // 1000000000, [0, 0])
		sg[0] += 1
		sg[1] += info["payload"]
		# conversa (local primeiro: no Tx a origem e local; no Rx, o destino)
		if proto in ("TCP", "UDP", "DNS"):
			ea, eb = (sh, sp or 0), (dh, dp or 0)
			ck = (proto if proto == "TCP" else "UDP", min(ea, eb), max(ea, eb))
		else:
			ea, eb = (sh, None), (dh, None)
			ck = (proto, min(sh, dh), max(sh, dh))
		conv = self.convs.get(ck)
		if conv is None:
			if direction == "Tx":
				a, b = (sh, sp), (dh, dp)
			else:
				a, b = (dh, dp), (sh, sp)
			conv = self.convs[ck] = {"a": a, "b": b, "proto": proto, "out": 0, "in": 0, "bytes": 0,
				"t0": t_ns, "t1": t_ns, "hs": None, "retr": 0, "zw": 0}
		elif proto == "DNS":
			conv["proto"] = "DNS"
		conv["out" if direction == "Tx" else "in"] += 1
		conv["bytes"] += info["payload"]
		conv["t1"] = max(conv["t1"], t_ns)
		if kind == "tcp":
			self._tcp(t_ns, direction, sh, sp, dh, dp, info, conv)
		elif kind == "dns_q":
			k = (sh, sp, dh, info["id"])
			if k not in self.queries and len(self.queries) < 20000:
				self.queries[k] = {"t": t_ns, "dir": direction, "name": info["name"], "qtype": info["qtype"],
					"server": dh, "rt": None, "answers": None, "rcode": None, "rest": ""}
		elif kind == "dns_r":
			q = self.queries.get((dh, dp, sh, info["id"]))
			if q is None and len(self.orphan_dns) < 2000:
				self.orphan_dns.append({"t": t_ns, "server": sh, "rest": info["rest"],
					"answers": info["answers"], "rcode": info["rcode"]})
			if q is not None and q["rt"] is None:
				q["rt"] = t_ns
				q["answers"] = info["answers"]
				q["rcode"] = info["rcode"]
				q["rest"] = info["rest"]
		elif kind == "icmp_req":
			k = (sh, dh, info["id"], info["seq"])
			if k not in self.pings and len(self.pings) < 20000:
				self.pings[k] = {"t": t_ns, "dir": direction, "rt": None, "plen": info.get("plen")}
		elif kind == "icmp_rep":
			p = self.pings.get((dh, sh, info["id"], info["seq"]))
			if p is None and len(self.orphan_pings) < 2000:
				self.orphan_pings.append({"t": t_ns, "src": sh, "dst": dh, "seq": info["seq"], "plen": info.get("plen")})
			if p is not None and p["rt"] is None:
				p["rt"] = t_ns
		elif kind == "icmp_err" and len(self.icmp_errors) < 200:
			self.icmp_errors.append((t_ns, sh, dh, info["text"]))
		# lista de pacotes (aba Pacotes)
		if len(self.listed) < self.max_listed:
			self.listed.append((t_ns, self._linha(t_ns, direction, sh, sp, dh, dp, info)))
			self.prows.append((t_ns, [fmt_time(t_ns), _("saiu") if direction == "Tx" else _("chegou"),
				fmt_ep(sh, sp), fmt_ep(dh, dp), proto, _detalhe_tabela(info)],
				kind in ("icmp_req", "icmp_rep") and info.get("plen") == MONITOR_PLEN))
		else:
			self.unlisted += 1

	def _tcp(self, t_ns, direction, sh, sp, dh, dp, info, conv=None):
		f = info["flags"]
		key = (sh, sp, dh, dp)
		rev = (dh, dp, sh, sp)
		s = self.syns.get(rev)
		if s is not None:
			s["answered"] = True
			if conv is not None and conv["hs"] is None and "S" in f and "." in f:
				conv["hs"] = t_ns - s["t"]     # do primeiro SYN ate o SYN+ACK
		if conv is not None and info.get("win") == 0 and "R" not in f and "S" not in f:
			conv["zw"] += 1
		syn = "S" in f and "." not in f
		if syn:
			s = self.syns.get(key)
			if s is None:
				if len(self.syns) < 20000:
					self.syns[key] = {"t": t_ns, "n": 1, "answered": False, "dir": direction}
		if "R" in f and len(self.rsts) < 300:
			self.rsts.append((t_ns, sh, sp, dh, dp))
		plen = info["payload"]
		if info["seq"] is not None and (plen > 0 or "S" in f or "F" in f):
			tk = (key, info["seq"], plen, "S" in f, "F" in f)
			if tk in self._tcpseen:
				self.retrans[key] += 1
				if conv is not None:
					conv["retr"] += 1
				if syn and key in self.syns:
					self.syns[key]["n"] += 1
			elif len(self._tcpseen) < 300000:
				self._tcpseen.add(tk)

	def _drop(self, t_ns, direction, razao, inner, tab):
		self.drop_events += 1
		texto = inner or (tab or "").strip() or "?"
		antes = self._dropseen.get(texto)
		if antes is not None and abs(t_ns - antes["t"]) < DEDUP_NS * 20:
			if razao and razao not in antes["reasons"]:
				antes["reasons"].append(razao)
			return
		src = dst = None
		tipo = None
		em = _RX_ENDPOINTS.match(inner) if inner else None
		if em:
			sh, sp = split_endpoint(em.group(1))
			dh, dp = split_endpoint(em.group(2))
			src, dst = fmt_ep(sh, sp), fmt_ep(dh, dp)
		else:
			mt = _RX_TIPO_QUADRO.search(texto)
			tipo = mt.group(1).strip() if mt else None
		reg = {"t": t_ns, "dir": direction, "text": texto, "reasons": [razao] if razao else [],
			"src": src, "dst": dst, "kind": tipo}
		self._dropseen[texto] = reg
		if len(self.drops) < 2000:
			self.drops.append(reg)
			self.listed.append((t_ns, reg))
			self.prows.append((t_ns, [fmt_time(t_ns), _("saiu") if direction == "Tx" else _("chegou"),
				_drop_ends(reg)[0], _drop_ends(reg)[1], _("Descartado"), ", ".join(reg["reasons"]) or _("não informado")], False))

	def _linha(self, t_ns, direction, sh, sp, dh, dp, info):
		kind = info["kind"]
		if kind == "tcp":
			det = _("TCP {flags}, {n} bytes").format(flags=flag_names(info["flags"]), n=info["payload"])
		elif kind == "dns_q":
			det = _("DNS consulta {tipo} {nome}").format(tipo=info["qtype"], nome=info["name"])
		elif kind == "dns_r":
			det = _("DNS resposta {id}").format(id=info["id"])
		elif kind == "icmp_req":
			det = _("ICMP echo pedido, id {id}, seq {seq}").format(id=info["id"], seq=info["seq"])
		elif kind == "icmp_rep":
			det = _("ICMP echo resposta, id {id}, seq {seq}").format(id=info["id"], seq=info["seq"])
		elif kind in ("icmp", "icmp_err"):
			det = _("ICMP: {texto}").format(texto=info["text"][:100])
		elif kind == "udp":
			det = _("UDP, {n} bytes").format(n=info["payload"])
		else:
			det = _("outro protocolo: {texto}").format(texto=info["text"][:100])
		return _("{hora} {sentido} {origem} para {destino}, {detalhe}").format(
			hora=fmt_time(t_ns), sentido=_("saiu") if direction == "Tx" else _("chegou"),
			origem=fmt_ep(sh, sp), destino=fmt_ep(dh, dp), detalhe=det)

	# --- resultados derivados ---

	def _margem(self):
		"""Itens iniciados nos ultimos 1,5 s da captura ainda podem estar
		esperando a resposta: nao contam como "sem resposta"."""
		return (self.last_ns or 0) - 1500000000

	def unanswered_syns(self):
		corte = self._margem()
		return [(k, s) for k, s in self.syns.items() if not s["answered"] and s["t"] < corte]

	def names(self):
		"""{ip: nome} aprendido com as respostas DNS desta propria captura: o nome que o programa
		perguntou (A e AAAA) vale mais que o nome reverso (PTR), que so preenche o que faltar."""
		out = {}
		reversos = []
		for q in self.queries.values():
			rest = q.get("rest") or ""
			if not rest or q.get("rt") is None:
				continue
			if q["qtype"] == "PTR":
				reversos.append(q)
				continue
			nome = q["name"].rstrip(".")
			for m in _RX_RESP_IP.finditer(rest):
				try:
					ip = str(ipaddress.ip_address(m.group(1)))
				except ValueError:
					continue
				out.setdefault(ip, nome)
		for q in reversos:
			ip = _ip_do_ptr(q["name"])
			m = _RX_RESP_PTR.search(q["rest"])
			if ip and m:
				out.setdefault(ip, m.group(1).rstrip("."))
		return out

	def unanswered_queries(self):
		corte = self._margem()
		return [q for q in self.queries.values() if q["rt"] is None and q["t"] < corte]

	def unanswered_pings(self):
		corte = self._margem()
		return [(k, p) for k, p in self.pings.items() if p["rt"] is None and p["dir"] == "Tx" and p["t"] < corte]

	def slow_queries(self):
		return [q for q in self.queries.values()
			if q["rt"] is not None and (q["rt"] - q["t"]) / 1000000.0 >= DNS_SLOW_MS]

	def has_problems(self):
		return bool(self.drops or self.rsts or self.retrans or self.unanswered_syns() or
			self.unanswered_queries() or self.unanswered_pings() or self.icmp_errors or self.slow_queries())


def parse_lines(lines, max_listed=DEFAULT_MAX_LISTED, max_events=MAX_EVENTS):
	"""Le as linhas do texto do pktmon e devolve a Analysis. Linhas que nao
	sao evento de pacote (inventario de componentes, contadores, cabecalhos)
	sao ignoradas: so conta quem tem a chave tecnica PktGroupId."""
	a = Analysis(max_listed)
	pend = None
	for bruto in lines:
		linha = bruto.rstrip("\r\n")
		if linha.startswith("\t"):
			if pend is not None:
				a._event(pend[0], pend[1], pend[2], linha.strip())
				pend = None
			continue
		if pend is not None:
			a._event(pend[0], pend[1], pend[2], "")
			pend = None
		if "PktGroupId:" not in linha:
			continue
		m = _RX_HEADER.match(linha)
		if not m:
			continue
		if a.events >= max_events:
			a.partial = True
			break
		resto = m.group(8)
		md = _RX_DIR.search(resto)
		mr = _RX_DROPREASON.search(resto) if "DropReason:" in resto else None
		t = _t_ns(m.group(1), m.group(2), m.group(3), m.group(4), m.group(5), m.group(6), m.group(7))
		pend = (t, md.group(1) if md else "Rx", mr.group(1) if mr else None)
	if pend is not None:
		a._event(pend[0], pend[1], pend[2], "")
	return a


def analyze_file(path, max_listed=DEFAULT_MAX_LISTED, max_events=MAX_EVENTS):
	with open_text(path) as f:
		return parse_lines(f, max_listed, max_events)


# ---------------------------------------------------------------------------
# Textos das abas
# ---------------------------------------------------------------------------

_MAX_ITENS = 15


def _mais(lista, texto_item):
	"""Linhas (ate _MAX_ITENS) + "e mais N" se passar."""
	out = [texto_item(x) for x in lista[:_MAX_ITENS]]
	if len(lista) > _MAX_ITENS:
		out.append(_("e mais {n}.").format(n=len(lista) - _MAX_ITENS))
	return out


def summary_line(a, secs):
	if a.total == 0 and not a.drops:
		return _("Nenhum pacote foi capturado. Confira o filtro (IP, porta e protocolo) e se havia tráfego durante a captura.")
	return _("Captura de {s} segundos: {n} pacotes distintos ({tx} enviados e {rx} recebidos). Descartados: {d}.").format(
		s=max(int(round(secs)), 1), n=a.total, tx=a.tx, rx=a.rx, d=len(a.drops))


def _tab_resumo(a, secs, hide_monitor=False):
	L = [summary_line(a, secs), ""]
	prob = []
	prob += _mais(a.drops, lambda d: (_("Pacote descartado às {hora}: {origem} para {destino}, motivo: {motivo}.").format(
		hora=fmt_time(d["t"]), origem=d["src"], destino=d["dst"] or "?",
		motivo=", ".join(d["reasons"]) or _("não informado")) if d.get("src") else
		_("Pacote descartado às {hora}: {tipo}, motivo: {motivo}.").format(
		hora=fmt_time(d["t"]), tipo=_drop_ends(d)[1], motivo=", ".join(d["reasons"]) or _("não informado"))))
	prob += _mais(a.unanswered_syns(), lambda kv: _("Sem resposta ao pedido de conexão: {origem} para {destino} ({n} SYN enviados).").format(
		origem=fmt_ep(kv[0][0], kv[0][1]), destino=fmt_ep(kv[0][2], kv[0][3]), n=kv[1]["n"]))
	prob += _mais(a.rsts, lambda r: _("Conexão encerrada à força (RST) às {hora}: {origem} para {destino}.").format(
		hora=fmt_time(r[0]), origem=fmt_ep(r[1], r[2]), destino=fmt_ep(r[3], r[4])))
	prob += _mais(a.retrans.most_common(), lambda kv: _("Retransmissões TCP: {origem} para {destino}, {n} pacotes repetidos.").format(
		origem=fmt_ep(kv[0][0], kv[0][1]), destino=fmt_ep(kv[0][2], kv[0][3]), n=kv[1]))
	prob += _mais(a.unanswered_queries(), lambda q: _("DNS sem resposta: {nome} ({tipo}) ao servidor {servidor}.").format(
		nome=q["name"], tipo=q["qtype"], servidor=q["server"]))
	prob += _mais(a.slow_queries(), lambda q: _("DNS lento: {nome} ({tipo}) levou {ms} ms no servidor {servidor}.").format(
		nome=q["name"], tipo=q["qtype"], ms=int((q["rt"] - q["t"]) / 1000000), servidor=q["server"]))
	prob += _mais([kv for kv in a.unanswered_pings() if not (hide_monitor and kv[1].get("plen") == MONITOR_PLEN)], lambda kv: _("Ping sem resposta: {origem} para {destino}, seq {seq}.").format(
		origem=kv[0][0], destino=kv[0][1], seq=kv[0][3]))
	prob += _mais(a.icmp_errors, lambda e: _("ICMP de erro às {hora}: {origem} para {destino}, {texto}.").format(
		hora=fmt_time(e[0]), origem=e[1], destino=e[2], texto=e[3][:100]))
	if prob:
		L.append(_("Ocorrências observadas:"))
		L += prob
	elif a.total or a.drops:
		L.append(_("Nenhuma ocorrência observada."))
	L.append("")
	L.append(_("Protocolos: TCP {tcp}, UDP {udp}, ICMP {icmp}, DNS {dns}, outros {outros}.").format(
		tcp=a.protos["TCP"], udp=a.protos["UDP"], icmp=a.protos["ICMP"], dns=a.protos["DNS"], outros=a.protos["OUTRO"]))
	L.append(_("Dados transportados: {n} bytes.").format(n=a.bytes))
	if a.orphan_dns or a.orphan_pings:
		L.append(_("Atenção: o pktmon registrou {n} respostas sem o pedido correspondente (pings: {p}, DNS: {d}). Ele perdeu parte dos pacotes enviados; elas aparecem marcadas nas abas.").format(
			n=len(a.orphan_dns) + len(a.orphan_pings), p=len(a.orphan_pings), d=len(a.orphan_dns)))
	if a.skipped:
		L.append(_("{n} eventos não puderam ser interpretados e foram ignorados.").format(n=a.skipped))
	if a.partial:
		L.append(_("A captura era grande demais: só os primeiros {n} eventos foram analisados.").format(n=a.events))
	return "\n".join(L).strip() + "\n"


def _tab_conversas(a):
	convs = sorted(a.convs.values(), key=lambda c: c["out"] + c["in"], reverse=True)
	if not convs:
		return _("Nenhuma conversa.") + "\n"
	L = [_("{n} conversas, das mais ativas para as menos ativas:").format(n=len(convs)), ""]
	for c in convs[:300]:
		L.append(_("{a} e {b} ({proto}): {out} enviados, {inn} recebidos, {bytes} bytes de dados").format(
			a=fmt_ep(*c["a"]), b=fmt_ep(*c["b"]), proto=c["proto"], out=c["out"], inn=c["in"], bytes=c["bytes"]))
	if len(convs) > 300:
		L.append(_("e mais {n}.").format(n=len(convs) - 300))
	return "\n".join(L) + "\n"


def _resultado_dns(q):
	if q["rt"] is None:
		return _("sem resposta")
	ms = int(round((q["rt"] - q["t"]) / 1000000.0))
	if q["rcode"] and q["rcode"].lower() not in ("noerror",):
		return _("respondeu em {ms} ms com erro {erro}").format(ms=ms, erro=q["rcode"])
	if not q["answers"]:
		return _("respondeu em {ms} ms, sem registros").format(ms=ms)
	return _("respondeu em {ms} ms: {resposta}").format(ms=ms, resposta=q["rest"][:120] or str(q["answers"]))


def _tab_dns(a):
	L = [_("Consultas DNS:")]
	if a.queries:
		for q in a.queries.values():
			L.append(_("{hora} {nome} ({tipo}) ao servidor {servidor}: {resultado}").format(
				hora=fmt_time(q["t"]), nome=q["name"], tipo=q["qtype"], servidor=q["server"], resultado=_resultado_dns(q)))
	else:
		L.append(_("Nenhuma consulta DNS."))
	L += ["", _("Pings:")]
	if a.pings:
		for (orig, dest, _id, seq), p in a.pings.items():
			if p["rt"] is None:
				res = _("sem resposta")
			else:
				res = _("{ms} ms").format(ms=int(round((p["rt"] - p["t"]) / 1000000.0)))
			L.append(_("{hora} {origem} para {destino}, seq {seq}: {resultado}").format(
				hora=fmt_time(p["t"]), origem=orig, destino=dest, seq=seq, resultado=res))
	else:
		L.append(_("Nenhum ping."))
	return "\n".join(L) + "\n"


def _tab_pacotes(a):
	itens = sorted(a.listed, key=lambda x: x[0])
	if not itens:
		return _("Nenhum pacote.") + "\n"
	L = [_("{n} pacotes distintos, em ordem de horário.").format(n=a.total)]
	if a.unlisted:
		L.append(_("Mostrando só os primeiros {m}; o restante foi contado no resumo. Salve a captura para ver tudo no Wireshark.").format(m=len(a.listed) - len(a.drops)))
	L.append("")
	for t, x in itens:
		if isinstance(x, dict):
			L.append(_("{hora} DESCARTADO ({motivo}): {resumo}").format(
				hora=fmt_time(t), motivo=", ".join(x["reasons"]) or _("não informado"), resumo=x["text"][:140]))
		else:
			L.append(x)
	return "\n".join(L) + "\n"


_RX_IP_PORTA = re.compile(r"\[([0-9A-Fa-f:.]+)\](?::(\d+))?|(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?(?![\d.])")
_RX_NUMERO = re.compile(r"^-?(\d+(?:[.,]\d+)?)\s*[A-Za-zµ%]*$")


# ---------------------------------------------------------------------------
# Programa dono de cada porta local
# ---------------------------------------------------------------------------

_RX_NETSTAT = re.compile(r"^\s*(TCP|UDP)\s+(\S+)\s+(\S+)(?:\s+[A-Za-z_]+)?\s+(\d+)\s*$")


def parse_netstat(texto):
	"""[(proto, porta_local, pid)] de 'netstat -ano' (as linhas de dados nao dependem do idioma)."""
	out = []
	for linha in (texto or "").splitlines():
		m = _RX_NETSTAT.match(linha)
		if not m:
			continue
		try:
			porta = int(m.group(2).rsplit(":", 1)[1])
		except (IndexError, ValueError):
			continue
		out.append((m.group(1), porta, int(m.group(4))))
	return out


def parse_tasklist(texto):
	"""{pid: nome} de 'tasklist /fo csv /nh'."""
	import csv
	out = {}
	for campos in csv.reader(io.StringIO(texto or "")):
		if len(campos) >= 2 and campos[1].strip().isdigit():
			out[int(campos[1])] = campos[0].strip()
	return out


class OwnerSampler:
	"""Durante a captura, de tempos em tempos anota qual programa e dono de cada porta local
	(netstat -ano + tasklist). Conexoes que abrem e fecham entre duas fotos nao aparecem:
	o resultado e "o programa provavel", nunca uma certeza. `runner(args)` devolve o texto
	do comando (ou None se falhou); fica por conta de quem chama (registro, codepage, tempo limite)."""

	MAX_POR_PORTA = 3

	def __init__(self, runner, intervalo=3.0):
		self._runner = runner
		self._intervalo = intervalo
		self.owners = {}           # (proto, porta) -> [nomes]
		self.snapshots = 0
		self._parar = threading.Event()
		self._th = None

	@property
	def started(self):
		return self._th is not None

	def snapshot(self):
		try:
			net = self._runner(["netstat", "-ano"])
			tl = self._runner(["tasklist", "/fo", "csv", "/nh"])
		except Exception:
			return
		if not net or not tl:
			return
		nomes = parse_tasklist(tl)
		for proto, porta, pid in parse_netstat(net):
			nome = nomes.get(pid)
			if not nome or pid == 0:
				continue
			lista = self.owners.setdefault((proto, porta), [])
			if nome not in lista and len(lista) < self.MAX_POR_PORTA:
				lista.append(nome)
		self.snapshots += 1

	def _laco(self):
		self.snapshot()
		while not self._parar.wait(self._intervalo):
			self.snapshot()

	def start(self):
		self._th = threading.Thread(target=self._laco, daemon=True)
		self._th.start()

	def stop(self):
		"""Para e faz uma ultima foto (as conexoes ainda abertas no fim)."""
		self._parar.set()
		if self._th is not None:
			self._th.join(15)
		self.snapshot()
		return self.owners


def owner_of(owners, proto, porta):
	"""Nome(s) do programa dono da porta local, ou ''. DNS conta como UDP (e tenta TCP)."""
	if not owners or porta is None:
		return ""
	protos = ("TCP",) if proto == "TCP" else ("UDP", "TCP")
	for p in protos:
		nomes = owners.get((p, porta))
		if nomes:
			return ", ".join(nomes)
	return ""


class Table:
	"""Uma tabela do resultado: colunas, linhas (listas de texto) e textos
	de apoio. As funcoes de texto sao puras (testaveis sem wx)."""

	def __init__(self, name, columns, rows, empty, note="", kind=""):
		self.name = name
		self.columns = columns
		self.rows = rows
		self.empty = empty
		self.note = note
		self.kind = kind   # problemas, conversas, dns, pings ou pacotes
		self.time_col = columns.index(_("Hora")) if _("Hora") in columns else None

	def line(self, row, col=-1):
		"""Texto de uma linha: col -1 = valores juntos; col >= 0 = 'Coluna: valor'."""
		if col < 0 or col >= len(self.columns):
			return ", ".join(str(v) for v in row if v not in ("", None))
		return "%s: %s" % (self.columns[col], row[col])

	def cell(self, row, col):
		"""Valor puro de uma celula (sem o nome da coluna)."""
		return str(row[col]) if 0 <= col < len(row) else ""

	def endpoints(self, row, col=-1):
		"""[(ip, porta ou None)] sem repetir, lidos da celula `col` (se ela tiver IP) ou da linha toda."""
		def acha(textos):
			out = []
			for t in textos:
				for m in _RX_IP_PORTA.finditer(str(t)):
					ip = m.group(1) or m.group(3)
					porta = m.group(2) if m.group(1) else m.group(4)
					try:
						obj = ipaddress.ip_address(ip)
					except ValueError:
						continue
					if obj.is_unspecified or obj.is_multicast or str(obj) == "255.255.255.255":
						continue
					par = (str(obj), int(porta) if porta and int(porta) <= 65535 else None)
					if par not in out:
						out.append(par)
			return out
		if 0 <= col < len(row):
			r = acha([row[col]])
			if r:
				return r
		return acha(row)

	@staticmethod
	def _chave(valor):
		"""Chave de ordenacao: numero (com unidade opcional) antes de texto."""
		v = str(valor).strip()
		m = _RX_NUMERO.match(v)
		if m:
			return (0, float(m.group(1).replace(",", ".")), "")
		return (1, 0.0, v.lower())

	def sorted_rows(self, rows, col, desc=False):
		return sorted(rows, key=lambda r: self._chave(r[col]) if col < len(r) else (1, 0.0, ""), reverse=desc)

	def first_at_or_after(self, hora):
		"""Indice da primeira linha com Hora >= `hora` (HH:MM:SS.mmm); a ultima se todas forem anteriores; None sem coluna de hora."""
		c = self.time_col
		if c is None or not self.rows:
			return None
		for i, r in enumerate(self.rows):
			if str(r[c]) >= hora:
				return i
		return len(self.rows) - 1

	def full(self, row):
		return "; ".join("%s: %s" % (c, v) for c, v in zip(self.columns, row) if v not in ("", None))

	def filtered(self, texto, active=None):
		base = self.quick_rows(self.rows, active) if active else list(self.rows)
		palavras = (texto or "").lower().split()
		if not palavras:
			return base
		return [r for r in base if all(p in " ".join(str(v) for v in r).lower() for p in palavras)]

	# --- filtros rapidos ("Mostrar so ...") ---

	_LENTO_MS = 100

	@staticmethod
	def parse_hora(texto, fim=False):
		"""'14:03', '14:03:05' ou '14:03:05.250' -> 'HH:MM:SS.mmm' (fim=True completa com .999 / :59).
		Vazio -> ''. Levanta ValueError se nao for um horario."""
		t = (texto or "").strip()
		if not t:
			return ""
		m = re.match(r"^(\d{1,2}):(\d{2})(?::(\d{2})(?:[.,](\d{1,3}))?)?$", t)
		if not m or int(m.group(1)) > 23 or int(m.group(2)) > 59 or (m.group(3) and int(m.group(3)) > 59):
			raise ValueError(texto)
		ss = m.group(3)
		ms = (m.group(4) or "").ljust(3, "0")
		if ss is None:
			ss, ms = ("59", "999") if fim else ("00", "000")
		elif not m.group(4):
			ms = "999" if fim else "000"
		return "%02d:%02d:%s.%s" % (int(m.group(1)), int(m.group(2)), ss, ms)

	@staticmethod
	def around(hora, segundos=1):
		"""(inicio, fim) 'HH:MM:SS.mmm' `segundos` para cada lado de `hora`."""
		h = str(hora)
		ms = ((int(h[0:2]) * 60 + int(h[3:5])) * 60 + int(h[6:8])) * 1000 + int(h[9:12] or 0)
		lim = 24 * 3600 * 1000 - 1

		def fmt(v):
			v = min(max(v, 0), lim)
			return "%02d:%02d:%02d.%03d" % (v // 3600000, (v // 60000) % 60, (v // 1000) % 60, v % 1000)
		return fmt(ms - segundos * 1000), fmt(ms + segundos * 1000)

	def _col(self, nome):
		return self.columns.index(nome) if nome in self.columns else None

	def _tem_ipv(self, ver):
		for r in self.rows:
			for ip, _porta in self.endpoints(r):
				if (":" in ip) == (ver == "6"):
					return True
		return False

	def quick_options(self):
		"""[(categoria, chave, rotulo)] dos filtros rapidos que mostram alguma coisa nesta tabela."""
		opts = []
		cp = self._col(_("Protocolo"))
		if cp is not None:
			vistos = sorted({str(r[cp]) for r in self.rows if str(r[cp]).strip()})
			for p in vistos:
				if p == _("Descartado"):
					# translators: filtro rapido da tabela Pacotes - so os pacotes que o Windows descartou
					opts.append(("proto", p, _("Só pacotes descartados")))
				else:
					opts.append(("proto", p, _("Só o protocolo {p}").format(p=p)))
		co = self._col(_("Organização"))
		if co is not None and self.kind == "conversas":
			for o in sorted({str(r[co]) for r in self.rows if str(r[co]).strip() not in ("", "-")}):
				opts.append(("org", o, _("Só a organização: {o}").format(o=o)))
		if self._tem_ipv("4"):
			opts.append(("ipv", "4", _("Só IPv4")))
		if self._tem_ipv("6"):
			opts.append(("ipv", "6", _("Só IPv6")))
		if self.kind == "conversas":
			opts.append(("prob", "sim", _("Só conversas com ocorrência")))
		elif self.kind == "dns":
			opts.append(("prob", "sim", _("Só consultas DNS sem resposta ou com erro")))
			opts.append(("prob", "lento", _("Só consultas DNS lentas (100 ms ou mais)")))
		elif self.kind == "pings":
			opts.append(("prob", "sim", _("Só pings sem resposta")))
		elif self.kind == "problemas":
			for t in sorted({str(r[0]) for r in self.rows}):
				opts.append(("tipo", t, _("Só o tipo: {t}").format(t=t)))
		elif self.kind == "estatisticas":
			for t in sorted({str(r[0]) for r in self.rows}):
				opts.append(("tipo", t, _("Só o grupo: {t}").format(t=t)))
		return opts

	def _pred(self, cat, key):
		if cat == "proto":
			c = self._col(_("Protocolo"))
			return lambda r: str(r[c]) == key
		if cat == "ipv":
			return lambda r: any((":" in ip) == (key == "6") for ip, _porta in self.endpoints(r))
		if cat == "tipo":
			return lambda r: str(r[0]) == key
		if cat == "org":
			c = self._col(_("Organização"))
			return lambda r: str(r[c]) == key
		if cat == "conv":
			par = frozenset(key)
			co, cd = self._col(_("Origem")), self._col(_("Destino"))
			return lambda r: co is not None and cd is not None and frozenset(
				(self._sem_nome(r[co]), self._sem_nome(r[cd]))) == par
		if cat == "hora":
			c = self.time_col
			lo, hi = key
			return lambda r: c is not None and lo <= str(r[c]) <= hi
		if cat == "prob":
			if self.kind == "conversas":
				c = self._col(_("Estado"))
				return lambda r: str(r[c]) != _("sem ocorrência")
			if self.kind == "dns":
				ct, cr = self._col(_("Tempo")), self._col(_("Resposta"))
				if key == "lento":
					def lento(r):
						m = _RX_NUMERO.match(str(r[ct]).strip())
						return bool(m) and float(m.group(1).replace(",", ".")) >= self._LENTO_MS
					return lento
				return lambda r: str(r[ct]).strip() == "-" or str(r[cr]).startswith(_("erro {erro}").split("{")[0].strip())
			if self.kind == "pings":
				c = self._col(_("Resultado"))
				return lambda r: str(r[c]) != _("respondeu")
		return lambda r: True

	@staticmethod
	def _sem_nome(celula):
		return str(celula).split(" (")[0].strip()

	def conv_key(self, row):
		"""(a, b) da conversa de uma linha das tabelas Conversas ou Pacotes (sem os nomes), ou None."""
		if self.kind == "conversas":
			ca, cb = 0, 1
		elif self.kind == "pacotes":
			ca, cb = self._col(_("Origem")), self._col(_("Destino"))
		else:
			return None
		if ca is None or cb is None or max(ca, cb) >= len(row):
			return None
		a, b = self._sem_nome(row[ca]), self._sem_nome(row[cb])
		if not _RX_IP_PORTA.match(a) or not _RX_IP_PORTA.match(b):
			return None
		return (a, b)

	def quick_rows(self, rows, active):
		if not active:
			return list(rows)
		preds = [self._pred(c, k) for c, k in active.items()]
		return [r for r in rows if all(p(r) for p in preds)]

	def quick_text(self, active):
		"""Frase com os filtros rapidos ligados (para falar)."""
		rot = {(c, k): t for c, k, t in self.quick_options()}
		partes = []
		for c, k in active.items():
			if c == "hora":
				partes.append(_("Só de {ini} até {fim}").format(ini=k[0][:8], fim=k[1][:8]))
			elif c == "conv":
				partes.append(_("Só a conversa entre {a} e {b}").format(a=k[0], b=k[1]))
			elif (c, k) in rot:
				partes.append(rot[(c, k)])
		return "; ".join(partes)


	def as_text(self, rows=None):
		linhas = ["\t".join(self.columns)]
		for r in (self.rows if rows is None else rows):
			linhas.append("\t".join(str(v) for v in r))
		return "\n".join(linhas)


def _resp_dns(rest, answers, rcode):
	"""Texto da resposta DNS para a tabela (sem o [|domain] do tcpdump)."""
	if rcode and rcode.lower() != "noerror":
		return _("erro {erro}").format(erro=rcode)
	if not answers:
		return _("sem registros")
	txt = (rest or "").strip()
	if "[|domain]" in txt:
		txt = txt.replace("[|domain]", "").strip(" ,") + (" " if txt.replace("[|domain]", "").strip(" ,") else "") + _("(resposta truncada)")
	return txt or str(answers)


def top_public_ips(a, n=20):
	"""Os `n` enderecos publicos (os que um servico de registro conhece) de maior trafego da captura."""
	out = []
	for ip, _v in sorted(a.hosts.items(), key=lambda kv: (kv[1][1], kv[1][0]), reverse=True):
		try:
			if ipaddress.ip_address(ip).is_global:
				out.append(ip)
		except ValueError:
			continue
		if len(out) >= n:
			break
	return out


def _fmt_pct(p):
	return ("%.1f" % p).replace(".", ",") + "%"


def _fmt_seg(seg):
	"""Segundos com a precisao que importa: 0,003 / 1,25 / 42 / 300."""
	if seg < 1:
		return ("%.3f" % seg).replace(".", ",")
	if seg < 100:
		return ("%.2f" % seg).rstrip("0").rstrip(".").replace(".", ",")
	return str(int(round(seg)))


def _com_nome(celula, nomes):
	"""'142.250.1.1:443' -> '142.250.1.1:443 (www.google.com)' quando o IP tem nome conhecido."""
	if not nomes:
		return celula
	m = _RX_IP_PORTA.match(str(celula))
	if not m or m.end() != len(str(celula)):
		return celula
	nome = nomes.get(m.group(1) or m.group(3))
	return "%s (%s)" % (celula, nome) if nome else celula


def build_tables(a, secs, hide_monitor=True, owners=None, orgs=None):
	"""Devolve (texto_do_resumo, [Table...]) na ordem: Problemas, Conversas,
	DNS, Pings, Pacotes, Estatisticas. hide_monitor esconde os pings de 16 bytes do Monitor.
	owners (de OwnerSampler) acrescenta a coluna Programa na tabela Conversas; orgs ({ip: organizacao},
	consultada a pedido) acrescenta a coluna Organizacao em Conversas e Estatisticas.
	Os IPs ganham o nome aprendido nas respostas DNS da propria captura."""
	def monitor(plen):
		return hide_monitor and plen == MONITOR_PLEN
	nomes = a.names()

	def nm(linha, *cols):
		linha = list(linha)
		for c in cols:
			linha[c] = _com_nome(linha[c], nomes)
		return linha

	# --- Problemas ---
	P = []
	for d in a.drops:
		P.append((d["t"], [_("Pacote descartado"), _drop_ends(d)[0], _drop_ends(d)[1], fmt_time(d["t"]),
			", ".join(d["reasons"]) or _("não informado")]))
	for k, sy in a.unanswered_syns():
		P.append((sy["t"], [_("Conexão sem resposta"), fmt_ep(k[0], k[1]), fmt_ep(k[2], k[3]), fmt_time(sy["t"]),
			_("{n} pedidos de conexão enviados").format(n=sy["n"])]))
	for r in a.rsts:
		P.append((r[0], [_("Conexão encerrada à força (RST)"), fmt_ep(r[1], r[2]), fmt_ep(r[3], r[4]), fmt_time(r[0]), ""]))
	for k, n in a.retrans.most_common():
		P.append((0, [_("Retransmissões TCP"), fmt_ep(k[0], k[1]), fmt_ep(k[2], k[3]), "",
			_("{n} pacotes repetidos").format(n=n)]))
	for q in a.unanswered_queries():
		P.append((q["t"], [_("DNS sem resposta"), "-", q["server"], fmt_time(q["t"]),
			_("{nome} (tipo {tipo})").format(nome=q["name"], tipo=q["qtype"])]))
	for q in a.slow_queries():
		P.append((q["t"], [_("DNS lento"), "-", q["server"], fmt_time(q["t"]),
			_("{nome} (tipo {tipo}): {ms} ms").format(nome=q["name"], tipo=q["qtype"], ms=int((q["rt"] - q["t"]) / 1000000))]))
	for k, p in a.unanswered_pings():
		if monitor(p.get("plen")):
			continue
		P.append((p["t"], [_("Ping sem resposta"), k[0], k[1], fmt_time(p["t"]), _("sequência {seq}").format(seq=k[3])]))
	for e in a.icmp_errors:
		P.append((e[0], [_("Erro ICMP"), e[1], e[2], fmt_time(e[0]), e[3][:100]]))
	P.sort(key=lambda x: x[0])
	t_prob = Table(_("Ocorrências"), [_("Tipo"), _("Origem"), _("Destino"), _("Hora"), _("Detalhe")],
		[nm(r, 1, 2) for _t, r in P], _("Nenhuma ocorrência observada."), kind="problemas")

	# --- Conversas ---
	sem_resp = set()
	for k, _s in a.unanswered_syns():
		sem_resp.add(frozenset(((k[0], k[1]), (k[2], k[3]))))
	com_rst = set()
	for r in a.rsts:
		com_rst.add(frozenset(((r[1], r[2]), (r[3], r[4]))))
	com_retr = set()
	for k in a.retrans:
		com_retr.add(frozenset(((k[0], k[1]), (k[2], k[3]))))
	C = []
	for c in sorted(a.convs.values(), key=lambda c: c["out"] + c["in"], reverse=True)[:500]:
		par = frozenset((tuple(c["a"]), tuple(c["b"])))
		if par in sem_resp:
			est = _("sem resposta ao pedido de conexão")
		elif par in com_rst:
			est = _("encerrada à força (RST)")
		elif par in com_retr:
			est = _("com retransmissões")
		else:
			est = _("sem ocorrência")
		linha = [fmt_ep(*c["a"]), _com_nome(fmt_ep(*c["b"]), nomes)]
		if orgs is not None:
			linha.append(orgs.get(c["b"][0]) or "-")
		linha.append(service_name(c["b"][1], c["a"][1]) or "-")
		if owners is not None:
			linha.append(owner_of(owners, c["proto"], c["a"][1]) or "-")
		tcp = c["proto"] == "TCP"
		hs = _("{ms} ms").format(ms=int(round(c["hs"] / 1000000.0))) if tcp and c.get("hs") is not None else "-"
		dur = _("{s} s").format(s=_fmt_seg((c["t1"] - c["t0"]) / 1e9))
		C.append(linha + [c["proto"], str(c["out"]), str(c["in"]), str(c["bytes"]), dur, hs,
			str(c["retr"]) if tcp else "-", str(c["zw"]) if tcp else "-", est])
	cols_c = [_("Local"), _("Remoto")] + ([_("Organização")] if orgs is not None else []) + [_("Serviço")] + (
		[_("Programa")] if owners is not None else []) + [
		_("Protocolo"), _("Enviados"), _("Recebidos"), _("Bytes de dados"), _("Duração"), _("Aperto de mão"),
		_("Retransmissões"), _("Janela zero"), _("Estado")]
	t_conv = Table(_("Conversas"), cols_c, C, _("Nenhuma conversa."), kind="conversas")

	# --- DNS ---
	D = []
	for q in a.queries.values():
		if q["rt"] is None:
			resp, tempo = _("sem resposta"), "-"
		else:
			resp = _resp_dns(q["rest"], q["answers"], q["rcode"])
			tempo = _("{ms} ms").format(ms=int(round((q["rt"] - q["t"]) / 1000000.0)))
		D.append((q["t"], [fmt_time(q["t"]), q["name"], q["qtype"], q["server"], resp, tempo]))
	for o in a.orphan_dns:
		D.append((o["t"], [fmt_time(o["t"]), _("(pedido não registrado)"), "?", o["server"],
			_resp_dns(o["rest"], o["answers"], o["rcode"]), "-"]))
	D.sort(key=lambda x: x[0])
	t_dns = Table(_("DNS"), [_("Hora"), _("Nome"), _("Tipo"), _("Servidor"), _("Resposta"), _("Tempo")],
		[r for _t, r in D], _("Nenhuma consulta DNS."), kind="dns")

	# --- Pings ---
	G = []
	oculto = 0
	for (orig, dest, _id, seq), p in a.pings.items():
		if monitor(p.get("plen")):
			oculto += 1
			continue
		if p["rt"] is None:
			res, tempo = _("sem resposta"), "-"
		else:
			res, tempo = _("respondeu"), _("{ms} ms").format(ms=int(round((p["rt"] - p["t"]) / 1000000.0)))
		G.append((p["t"], [fmt_time(p["t"]), orig, dest, str(seq), res, tempo]))
	for o in a.orphan_pings:
		if monitor(o.get("plen")):
			oculto += 1
			continue
		G.append((o["t"], [fmt_time(o["t"]), o["dst"], o["src"], str(o["seq"]), _("resposta (pedido não registrado)"), "-"]))
	G.sort(key=lambda x: x[0])
	nota_g = _("{n} pings do Monitor de Conexão ocultos.").format(n=oculto) if oculto else ""
	t_ping = Table(_("Pings"), [_("Hora"), _("Origem"), _("Destino"), _("Sequência"), _("Resultado"), _("Tempo")],
		[nm(r, 1, 2) for _t, r in G], _("Nenhum ping."), nota_g, kind="pings")

	# --- Pacotes ---
	K = sorted((x for x in a.prows if not (hide_monitor and x[2])), key=lambda x: x[0])
	nota_k = ""
	if a.unlisted:
		nota_k = _("Mostrando só os primeiros {m}; o restante foi contado no resumo. Salve a captura para ver tudo no Wireshark.").format(m=len(a.listed) - len(a.drops))
	t_pkt = Table(_("Pacotes"), [_("Hora"), _("Sentido"), _("Origem"), _("Destino"), _("Protocolo"), _("Detalhe")],
		[nm(r, 2, 3) for _t, r, _m in K], _("Nenhum pacote."), nota_k, kind="pacotes")

	# --- Estatisticas ---
	E = []
	total_b, total_p = a.bytes, a.total

	def parte(pk, by):
		if total_b:
			return _fmt_pct(100.0 * by / total_b)
		return _fmt_pct(100.0 * pk / total_p) if total_p else "-"
	grupo_h, grupo_p, grupo_s = _("Endereço"), _("Protocolo"), _("Segundo de maior tráfego")
	for ip, (pk, by) in sorted(a.hosts.items(), key=lambda kv: (kv[1][1], kv[1][0]), reverse=True)[:15]:
		E.append([grupo_h, _com_nome(ip, nomes), str(pk), str(by), parte(pk, by)] + ([orgs.get(ip) or "-"] if orgs is not None else []))
	for nome, n in a.protos.most_common():
		if n:
			E.append([grupo_p, nome, str(n), "-", _fmt_pct(100.0 * n / total_p) if total_p else "-"] + (["-"] if orgs is not None else []))
	for sg, (pk, by) in sorted(a.seconds.items(), key=lambda kv: (kv[1][1], kv[1][0]), reverse=True)[:5]:
		E.append([grupo_s, fmt_time(sg * 1000000000)[:8], str(pk), str(by), parte(pk, by)] + (["-"] if orgs is not None else []))
	nota_e = ""
	if orgs:
		por_org = {}
		for ip, (pk, by) in a.hosts.items():
			if orgs.get(ip):
				acc = por_org.setdefault(orgs[ip], [0, 0])
				acc[0] += pk
				acc[1] += by
		for org, (pk, by) in sorted(por_org.items(), key=lambda kv: (kv[1][1], kv[1][0]), reverse=True):
			E.append([_("Organização"), org, str(pk), str(by), parte(pk, by), org])
		nota_e = _("Organizações consultadas para os {n} endereços públicos de maior tráfego; os demais não foram consultados.").format(n=len(orgs))
	cols_e = [_("Grupo"), _("Item"), _("Pacotes"), _("Bytes de dados"), _("Participação")] + ([_("Organização")] if orgs is not None else [])
	t_est = Table(_("Estatísticas"), cols_e, E, _("Nenhuma estatística."), nota_e, kind="estatisticas")

	return _tab_resumo(a, secs, hide_monitor), [t_prob, t_conv, t_dns, t_ping, t_pkt, t_est]


def render_tabs(a, secs):
	"""[(rotulo, texto)] das 4 abas do resultado."""
	return [
		(_("Resumo"), _tab_resumo(a, secs)),
		(_("Conversas"), _tab_conversas(a)),
		(_("DNS e pings"), _tab_dns(a)),
		(_("Pacotes"), _tab_pacotes(a)),
	]


# ---------------------------------------------------------------------------
# Captura
# ---------------------------------------------------------------------------


class CaptureResult:
	def __init__(self):
		self.analysis = None
		self.error = None       # None, "elevation", "start", "filter", "no_output", "unknown", "internal"
		self.detail = ""
		self.workdir = None
		self.elapsed = 0.0
		self.params = None
		self.cancelled = False
		self.traceback = ""
		self.owners = None      # {(proto, porta): [programas]} do OwnerSampler, ou None
		self.orgs = None        # {ip: organizacao} consultada a pedido no menu da tabela, ou None

	def path(self, nome):
		return os.path.join(self.workdir, nome) if self.workdir else None

	def has_files(self):
		return bool(self.workdir) and os.path.isfile(self.path("c.etl"))

	def cleanup(self):
		if self.workdir:
			shutil.rmtree(self.workdir, ignore_errors=True)
			self.workdir = None


def cleanup_old(raiz=None, horas=24):
	"""Apaga pastas nt_cap_* antigas que uma execucao interrompida deixou."""
	raiz = raiz or tempfile.gettempdir()
	limite = time.time() - horas * 3600
	try:
		nomes = os.listdir(raiz)
	except OSError:
		return
	for n in nomes:
		p = os.path.join(raiz, n)
		if n.startswith("nt_cap_") and os.path.isdir(p):
			try:
				if os.path.getmtime(p) < limite:
					shutil.rmtree(p, ignore_errors=True)
			except OSError:
				pass


def run_capture(params, runner, **kw):
	"""Executa a captura inteira (ver _executa). Qualquer erro inesperado
	vira res.error == "internal" com o motivo em res.detail, e o que ja foi
	capturado continua disponivel para salvar: nunca levanta excecao."""
	res = CaptureResult()
	res.params = params
	try:
		_executa(res, params, runner, **kw)
	except Exception as e:
		import traceback
		res.error = "internal"
		tb = traceback.extract_tb(sys.exc_info()[2])
		onde = "%s:%s" % (os.path.basename(tb[-1].filename), tb[-1].lineno) if tb else "?"
		res.detail = "%s: %s (%s)" % (type(e).__name__, e, onde)
		res.traceback = traceback.format_exc()
	return res


def _executa(res, params, runner, cancel=None, on_started=None, full_packet=False,
		max_listed=DEFAULT_MAX_LISTED, workroot=None):
	"""Executa a captura inteira (bloqueia; chame de uma thread de fundo).
	runner(corpo_do_script, tempo_limite_s) -> (rc, texto) roda o script
	elevado. cancel (threading.Event) encerra antes do tempo, mas ainda
	converte e analisa o que foi capturado. on_started() e chamado quando o
	pktmon realmente comecou a capturar (depois do pedido de permissao)."""
	cleanup_old(workroot)
	res.workdir = tempfile.mkdtemp(prefix="nt_cap_", dir=workroot or tempfile.gettempdir())
	pronto = os.path.join(res.workdir, "ready")
	parar = os.path.join(res.workdir, "stop")
	fim = threading.Event()
	est = {"t0": None, "tc": None}

	def vigia():
		while not fim.is_set():
			if est["t0"] is None and os.path.exists(pronto):
				est["t0"] = time.monotonic()
				if on_started is not None:
					try:
						on_started()
					except Exception:
						pass
			if cancel is not None and cancel.is_set() and est["tc"] is None:
				est["tc"] = time.monotonic()
				try:
					open(parar, "w").close()
				except OSError:
					pass
			fim.wait(0.2)
	th = threading.Thread(target=vigia, daemon=True)
	th.start()
	try:
		rc, texto = runner(build_script(params, res.workdir, full_packet, user_sid=current_user_sid()), params["secs"] + 180)
	finally:
		fim.set()
		th.join(2)
	res.detail = texto or ""
	agora = time.monotonic()
	if est["t0"] is not None:
		fim_t = est["tc"] if est["tc"] is not None else agora
		res.elapsed = max(0.0, min(float(params["secs"]), fim_t - est["t0"]))
	res.cancelled = est["tc"] is not None
	if rc is None:
		res.error = "elevation"
		return res
	if rc == 11:
		res.error = "start"
		return res
	if rc == 12:
		res.error = "filter"
		return res
	if rc != 0:
		res.error = "unknown"
		return res
	txt = res.path("c.txt")
	if not os.path.isfile(txt):
		res.error = "no_output"
		return res
	res.analysis = analyze_file(txt, max_listed)
	try:
		os.remove(txt)    # so apaga se a analise deu certo: se falhou, ele fica para salvar e investigar
	except OSError:
		pass
	if not res.analysis.drops:
		try:
			os.remove(res.path("d.pcapng"))
		except OSError:
			pass


def report_text(res, resumo, tabelas, quando=None):
	"""Relatorio em texto da captura: cabecalho, o resumo e cada tabela com colunas separadas por TAB."""
	p = res.params or {}
	filtros = []
	if p.get("ip"):
		filtros.append(_("IP {ip}").format(ip=p["ip"] + ((" + " + p["ip2"]) if p.get("ip2") else "")))
	if p.get("port"):
		filtros.append(_("porta {porta}").format(porta=str(p["port"]) + ((" + " + str(p["port2"])) if p.get("port2") else "")))
	if p.get("proto"):
		filtros.append(_("protocolo {proto}").format(proto=p["proto"]))
	if p.get("flags"):
		filtros.append(_("flags TCP {flags}").format(flags=p["flags"]))
	if p.get("mac"):
		filtros.append(_("MAC {mac}").format(mac=p["mac"]))
	if p.get("vlan"):
		filtros.append(_("VLAN {vlan}").format(vlan=p["vlan"]))
	if p.get("ether"):
		filtros.append(_("tipo de quadro {tipo}").format(tipo=p["ether"]))
	L = [_("Relatório da captura de pacotes (Network Tools)"),
		_("Data: {data}").format(data=time.strftime("%Y-%m-%d %H:%M:%S", quando or time.localtime())),
		_("Duração da captura: {s} s").format(s=_fmt_seg(res.elapsed or p.get("secs") or 0)),
		_("Filtros: {filtros}").format(filtros="; ".join(filtros) if filtros else _("nenhum")), "",
		"== " + _("Resumo") + " ==", (resumo or "").rstrip(), ""]
	for t in tabelas:
		L.append("== %s ==" % t.name)
		if t.note:
			L.append(t.note)
		L.append(t.as_text() if t.rows else t.empty)
		L.append("")
	return "\n".join(L)


def save_report(texto, destino):
	"""Grava o relatorio (UTF-8 com BOM, para o Bloco de Notas) sem sobrescrever nada. Devolve o nome do arquivo."""
	base = "nt_relatorio_" + time.strftime("%Y%m%d_%H%M%S")
	alvo = os.path.join(destino, base + ".txt")
	n = 1
	while os.path.exists(alvo):
		n += 1
		alvo = os.path.join(destino, "%s_%d.txt" % (base, n))
	with open(alvo, "w", encoding="utf-8-sig", newline="\r\n") as f:
		f.write(texto)
	return os.path.basename(alvo)


def save_files(res, destino):
	"""Copia os arquivos da captura para a pasta escolhida. Devolve
	(nomes_salvos, falhas)."""
	base = "nt_captura_" + time.strftime("%Y%m%d_%H%M%S")
	origem = [("c.etl", base + ".etl"), ("c.pcapng", base + ".pcapng"), ("d.pcapng", base + "_descartes.pcapng"),
		("c.txt", base + ".txt")]   # o .txt so sobra quando a analise falhou
	salvos, falhas = [], []
	for fonte, nome in origem:
		p = res.path(fonte) if res.workdir else None
		if not p or not os.path.isfile(p):
			continue
		alvo = os.path.join(destino, nome)
		n = 1
		while os.path.exists(alvo):
			n += 1
			raiz, ext = os.path.splitext(nome)
			alvo = os.path.join(destino, "%s_%d%s" % (raiz, n, ext))
		try:
			shutil.copyfile(p, alvo)
			salvos.append(os.path.basename(alvo))
		except OSError as e:
			falhas.append("%s: %s" % (nome, e))
	return salvos, falhas


# ---------------------------------------------------------------------------
# Linha de comando: python pktcapture.py selftest | analyze ARQUIVO.txt
# ---------------------------------------------------------------------------


def _is_admin():
	try:
		import ctypes
		return bool(ctypes.windll.shell32.IsUserAnAdmin())
	except Exception:
		return False


def _traffic(secs):
	"""Gera um pouco de trafego de todo tipo durante o autoteste."""
	import socket
	time.sleep(1.5)
	fim = time.time() + max(secs - 3, 1)
	while time.time() < fim:
		try:
			socket.getaddrinfo("example.com", 443)
		except OSError:
			pass
		try:
			s = socket.create_connection(("example.com", 80), timeout=3)
			s.sendall(b"HEAD / HTTP/1.0\r\nHost: example.com\r\n\r\n")
			s.recv(100)
			s.close()
		except OSError:
			pass
		try:
			socket.create_connection(("127.0.0.1", 9), timeout=1).close()   # porta fechada: RST
		except OSError:
			pass
		try:
			subprocess.run(["ping", "-n", "2", "1.1.1.1"], capture_output=True, timeout=8)
		except Exception:
			pass
		time.sleep(0.5)


def selftest(secs=8):
	"""Roda uma captura de verdade num prompt elevado e imprime um relatorio
	para colar de volta (nao grava nada fora da pasta temporaria)."""
	print("== Autoteste da captura de pacotes ==")
	print("Python %s, plataforma %s" % (sys.version.split()[0], sys.platform))
	ok = True

	def passo(nome, cond, extra=""):
		nonlocal ok
		print(("OK     " if cond else "FALHOU ") + nome + ((" - " + extra) if extra else ""))
		ok = ok and bool(cond)
		return cond
	if not passo("Windows com pktmon", pktmon_available(), pktmon_path() or "pktmon.exe nao encontrado"):
		return 1
	if not passo("Prompt elevado (Administrador)", _is_admin(), "abra o Prompt de Comando como Administrador"):
		return 1
	params, erro = validate("", "", "", secs)
	passo("Parametros validos", params is not None, str(erro))
	inicio = []
	t = threading.Thread(target=_traffic, args=(secs,), daemon=True)
	res = run_capture(params, local_runner, on_started=lambda: (inicio.append(time.time()), t.start()),
		max_listed=300)
	t.join(timeout=20)
	passo("Captura iniciou", bool(inicio), res.error or "")
	passo("Sem erro do pktmon", res.error is None, "%s %s" % (res.error, res.detail[:200]))
	if res.error is None and res.analysis is not None:
		a = res.analysis
		passo("Texto analisado", a.events > 0, "%d eventos, %d pacotes distintos" % (a.events, a.total))
		passo("Copias deduplicadas", a.total <= a.events, "%d eventos para %d pacotes" % (a.events, a.total))
		passo("Arquivo .etl gerado", res.has_files())
		passo("Arquivo .pcapng gerado", os.path.isfile(res.path("c.pcapng")))
		print("")
		for rotulo, texto in render_tabs(a, res.elapsed or secs):
			print("--- aba: %s ---" % rotulo)
			print("\n".join(texto.splitlines()[:40]))
	pasta = res.workdir
	res.cleanup()
	passo("Pasta temporaria removida", not (pasta and os.path.exists(pasta)))
	print("")
	print("RESULTADO: " + ("tudo certo" if ok else "ha falhas acima"))
	return 0 if ok else 2


def dns_query_bytes(nome, ident, qtype=1):
	"""Consulta DNS minima (1 pergunta, tipo A por padrao) para a zona de teste."""
	import struct
	corpo = b"".join(bytes([len(p)]) + p.encode("ascii") for p in nome.strip(".").split(".")) + b"\x00"
	return struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + corpo + struct.pack(">HH", qtype, 1)


# Endereco de documentacao (RFC 5737): nunca responde, serve para provocar "sem resposta".
_MUDO = "192.0.2.1"


def zona_de_teste(entrada=input, saida=print):
	"""Gera, em momentos conhecidos, um trafego cujo resultado e previsivel,
	para conferir o que a captura mostra. Nao precisa de Administrador."""
	import socket
	t0 = [None]

	def marca(texto):
		if t0[0] is None:
			t0[0] = time.time()
		saida("[%4.1f s] %s" % (time.time() - t0[0], texto))

	saida("== Zona de teste da captura de pacotes ==")
	saida("1. No NVDA, abra o menu, Captura de Pacotes, Capturar tráfego, deixe tudo em branco e use 30 segundos.")
	saida("2. Assim que o NVDA falar 'Capturando', volte aqui e aperte Enter.")
	saida("3. Espere este programa terminar (cerca de 20 segundos) e aguarde a janela de resultado.")
	entrada("Aperte Enter quando a captura estiver rodando: ")
	esperado = []
	marca("1/6 ping 1.1.1.1, 3 vezes")
	try:
		subprocess.run(["ping", "-n", "3", "1.1.1.1"], capture_output=True, timeout=15)
	except Exception as e:
		saida("   falhou: %s" % e)
	esperado.append("Ping: 3 pedidos e 3 respostas de 1.1.1.1, todos respondidos.")
	for n, (nome, srv, rotulo) in enumerate((
			("example.com", "1.1.1.1", "2/6 consulta DNS A example.com ao 1.1.1.1"),
			("nome-que-nao-existe-zt.example.com", "1.1.1.1", "3/6 consulta DNS de um nome que nao existe ao 1.1.1.1"),
			("example.com", _MUDO, "4/6 consulta DNS ao servidor mudo %s (sem resposta)" % _MUDO)), 1):
		marca(rotulo)
		s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
		s.settimeout(3)
		try:
			s.sendto(dns_query_bytes(nome, 0x5A00 + n), (srv, 53))
			s.recvfrom(2048)
		except OSError:
			pass
		s.close()
	esperado.append("DNS: example.com respondido pelo 1.1.1.1 (com 2 ou mais registros), o nome inexistente respondido sem registros, e a consulta ao %s SEM resposta." % _MUDO)
	marca("5/6 conexao TCP completa com 1.1.1.1 porta 443")
	try:
		socket.create_connection(("1.1.1.1", 443), timeout=5).close()
	except OSError as e:
		saida("   falhou: %s" % e)
	esperado.append("TCP: 1.1.1.1 porta 443 com SYN, resposta e encerramento (sem problema).")
	marca("6/6 tentativa de conexao TCP a %s porta 81 (ninguem responde)" % _MUDO)
	try:
		socket.create_connection((_MUDO, 81), timeout=4).close()
	except OSError:
		pass
	esperado.append("TCP: pedido de conexao a %s porta 81 SEM resposta, com SYN repetidos (retransmissoes)." % _MUDO)
	marca("fim do trafego")
	saida("")
	saida("O que a captura DEVE mostrar (confira nas abas):")
	for linha in esperado:
		saida(" - " + linha)
	saida("Depois dos itens acima, a aba Resumo deve listar em 'Ocorrências observadas': a consulta DNS sem resposta e a conexao sem resposta a %s." % _MUDO)
	saida("O trafego do proprio Windows e do Monitor de Conexao tambem aparece; e normal.")
	return 0


def main(argv):
	if len(argv) >= 2 and argv[1] == "zona":
		return zona_de_teste()
	if len(argv) >= 2 and argv[1] == "selftest":
		secs = int(argv[2]) if len(argv) > 2 and argv[2].isdigit() else 8
		return selftest(max(5, min(secs, MAX_SECS)))
	if len(argv) >= 3 and argv[1] == "analyze":
		a = analyze_file(argv[2])
		for rotulo, texto in render_tabs(a, 0):
			print("--- aba: %s ---" % rotulo)
			print(texto)
		return 0
	print("Uso:\n  python pktcapture.py selftest [segundos]   (Prompt como Administrador)\n"
		"  python pktcapture.py zona                    (trafego conhecido para conferir a captura do menu)\n"
		"  python pktcapture.py analyze ARQUIVO.txt     (texto gerado por: pktmon etl2txt)")
	return 1


if __name__ == "__main__":
	sys.exit(main(sys.argv))
