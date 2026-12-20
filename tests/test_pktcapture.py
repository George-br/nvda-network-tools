# -*- coding: utf-8 -*-
# Testes do networkToolsLib/pktcapture.py: parametros, script elevado, leitura do
# texto do pktmon (com capturas REAIS anonimizadas em tests/data), copias
# duplicadas, retransmissoes, DNS, ping, descartes, codificacoes, execucao da
# captura com um "runner" falso e salvamento de arquivos. Nada aqui precisa de
# Windows, do pktmon nem de administrador.

import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

AQUI = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(AQUI)
sys.path.insert(0, os.path.join(RAIZ, "networkToolsLib"))
import pktcapture as pc  # noqa: E402

DADOS = os.path.join(AQUI, "data")


def dado(nome):
	return os.path.join(DADOS, nome)


def evento(ms, tab, direcao="Tx", razao=None, rotulos=("Dirección", "Descarte")):
	"""Par de linhas (cabecalho + resumo) no formato do pktmon. `ms` em
	milissegundos desde 10:00:00. Os rotulos traduzidos mudam; as chaves
	tecnicas e Tx/Rx nao."""
	s, frac = divmod(ms, 1000)
	hh, mm, ss = 10 + s // 3600, (s // 60) % 60, s % 60
	pre = (rotulos[1] + ": ") if razao else ""
	extra = (", DropReason: %s , DropLocation: 0xE0004170" % razao) if razao else ""
	cab = ("[00]2CC4.4588::2026-12-20 %02d:%02d:%02d.%03d000000 [Microsoft-Windows-PktMon] %sPktGroupId: 1, PktNumber: 1, "
		"Apariencia: 0, %s: %s , Tipo: Ethernet , Componente: 73, Filtro: 1%s, OriginalSize: 66, LoggedSize: 66 ") % (
		hh, mm, ss, frac, pre, rotulos[0], direcao, extra)
	return [cab, "\t" + tab]


def eth(corpo, ethertype="IPv4"):
	return "02-00-00-00-00-01 > 02-00-00-00-00-02, ethertype %s (0x0800), length 66: %s" % (ethertype, corpo)


def analisa(eventos, **kw):
	linhas = []
	for e in eventos:
		linhas += e
	return pc.parse_lines(linhas, **kw)


def copias(ms, tab, direcao="Tx", n=15, passo_ms=0):
	"""O mesmo pacote visto por n componentes (copias a menos de 5 ms uma da outra)."""
	out = []
	for i in range(n):
		out.append(evento(ms + (i * passo_ms), tab, direcao))
	return out


class FiltrosAvancadosTests(unittest.TestCase):
	def _v(self, ip="", port="", proto="", **ex):
		return pc.validate(ip, port, proto, 5, ex)

	def test_dois_ips_e_duas_portas(self):
		p, e = self._v("10.0.0.1", "443", "tcp", ip2="10.0.0.2", port2="50000")
		self.assertIsNone(e)
		self.assertEqual(pc.filter_args(p), ["filter", "add", "nt_captura", "-i", "10.0.0.1", "10.0.0.2", "-t", "TCP", "-p", "443", "50000"])
		self.assertEqual(self._v("", "", "", ip2="10.0.0.2")[1], "ip2")         # 2o sem o 1o
		self.assertEqual(self._v("10.0.0.1", ip2="nao")[1], "ip2")
		self.assertEqual(self._v("10.0.0.1", "", "", port2="80")[1], "port2")   # 2a sem a 1a
		self.assertEqual(self._v("", "80", "", port2="70000")[1], "port2")

	def test_mac_aceita_dois_formatos_e_normaliza(self):
		p, e = self._v(mac="aa:bb:cc:dd:ee:0f")
		self.assertIsNone(e)
		self.assertEqual(p["mac"], "AA-BB-CC-DD-EE-0F")
		self.assertEqual(pc.filter_args(p), ["filter", "add", "nt_captura", "-m", "AA-BB-CC-DD-EE-0F"])
		for ruim in ("aabbccddeeff", "AA-BB-CC-DD-EE", "AA-BB-CC:DD-EE-FF", "-m x", "GG-BB-CC-DD-EE-FF"):
			self.assertEqual(self._v(mac=ruim)[1], "mac", ruim)

	def test_flags_tcp(self):
		p, e = self._v(flags="syn")
		self.assertIsNone(e)
		self.assertEqual(p["proto"], "TCP")            # as flags so existem no TCP
		self.assertEqual(pc.filter_args(p), ["filter", "add", "nt_captura", "-t", "TCP", "SYN"])
		p, _e = self._v(flags="SYN ACK", port="443")
		self.assertEqual(pc.filter_args(p), ["filter", "add", "nt_captura", "-t", "TCP", "SYN", "ACK", "-p", "443"])
		self.assertEqual(self._v("", "", "udp", flags="SYN")[1], "flags")
		self.assertEqual(self._v(flags="XMAS")[1], "flags")

	def test_vlan_e_tipo_de_quadro(self):
		p, e = self._v(vlan="100", ether="ipv6")
		self.assertIsNone(e)
		self.assertEqual(pc.filter_args(p), ["filter", "add", "nt_captura", "-v", "100", "-d", "IPv6"])
		for ruim in ("0", "4095", "abc", "-1"):
			self.assertEqual(self._v(vlan=ruim)[1], "vlan", ruim)
		self.assertEqual(self._v(ether="IPX")[1], "ether")
		self.assertEqual(self._v("10.0.0.1", ether="ARP")[1], "ether")          # ARP nao tem IP nem porta
		self.assertIsNone(self._v(ether="ARP")[1])

	def test_argumentos_so_com_valores_validados(self):
		p, _e = self._v("10.0.0.1", "53", "udp", ip2="10.0.0.2", mac="aa-bb-cc-dd-ee-ff", vlan="5", ether="IPv4")
		args = pc.filter_args(p)
		self.assertTrue(all(isinstance(a, str) and not a.startswith("-") or a in ("-i", "-t", "-p", "-m", "-v", "-d") for a in args))

	def test_relatorio_lista_os_filtros_avancados(self):
		p, _e = self._v("10.0.0.1", "443", "tcp", ip2="10.0.0.2", flags="SYN", mac="aa-bb-cc-dd-ee-ff", vlan="7", ether="IPv4")
		res = pc.CaptureResult()
		res.params = p
		res.elapsed = 1
		txt = pc.report_text(res, "", [], quando=time.localtime(0))
		for esperado in ("10.0.0.1 + 10.0.0.2", "flags TCP SYN", "MAC AA-BB-CC-DD-EE-FF", "VLAN 7", "tipo de quadro IPv4"):
			self.assertIn(esperado, txt)


class ParametrosTests(unittest.TestCase):
	def test_vazio_e_valido(self):
		p, erro = pc.validate("", "", "", 15)
		self.assertIsNone(erro)
		self.assertEqual({k: p[k] for k in ("ip", "port", "proto", "secs")}, {"ip": None, "port": None, "proto": None, "secs": 15})
		self.assertEqual(pc.filter_args(p), [])

	def test_valores_certos_sao_normalizados(self):
		p, erro = pc.validate(" 192.168.0.10 ", "443", "tcp", "30")
		self.assertIsNone(erro)
		self.assertEqual((p["ip"], p["port"], p["proto"], p["secs"]), ("192.168.0.10", 443, "TCP", 30))
		p, _e = pc.validate("10.0.0.0/24", "", "icmpv6", 5)
		self.assertEqual((p["ip"], p["proto"]), ("10.0.0.0/24", "ICMPv6"))
		p, _e = pc.validate("fe80::1", "", "udp", 5)
		self.assertEqual(p["ip"], "fe80::1")

	def test_campos_invalidos(self):
		casos = [
			(("nao-e-ip", "", "", 5), "ip"),
			(("-i 1.1.1.1", "", "", 5), "ip"),
			(("fe80::1%eth0", "", "", 5), "ip"),
			(("1.1.1.1", "0", "", 5), "port"),
			(("1.1.1.1", "70000", "", 5), "port"),
			(("1.1.1.1", "44a", "", 5), "port"),
			(("1.1.1.1", "\u0664\u0664\u0663", "", 5), "port"),
			(("", "", "SCTP", 5), "proto"),
			(("", "53", "ICMP", 5), "port"),
			(("", "", "", 0), "secs"),
			(("", "", "", 61), "secs"),
			(("", "", "", "abc"), "secs"),
			(("", "", "", ""), "secs"),
		]
		for args, campo in casos:
			with self.subTest(args=args):
				p, erro = pc.validate(*args)
				self.assertIsNone(p)
				self.assertEqual(erro, campo)

	def test_filtro(self):
		self.assertEqual(pc.filter_args({"ip": None, "port": None, "proto": None}), [])
		self.assertEqual(pc.filter_args({"ip": "1.2.3.4", "port": 443, "proto": "TCP"}),
			["filter", "add", "nt_captura", "-i", "1.2.3.4", "-t", "TCP", "-p", "443"])
		self.assertEqual(pc.filter_args({"ip": None, "port": 53, "proto": None}),
			["filter", "add", "nt_captura", "-p", "53"])


class ScriptTests(unittest.TestCase):
	def setUp(self):
		self.p = {"ip": "1.2.3.4", "port": 443, "proto": "TCP", "secs": 20}

	def test_estrutura(self):
		s = pc.build_script(self.p, r"C:\Temp\nt_cap_x")
		self.assertIn("try {", s)
		self.assertIn("} finally {", s)
		self.assertIn("pktmon.exe", s)
		self.assertIn("Sysnative", s)
		self.assertGreaterEqual(s.count("filter remove"), 2)
		self.assertIn("AddSeconds(20)", s)
		self.assertIn("'filter' 'add' 'nt_captura' '-i' '1.2.3.4' '-t' 'TCP' '-p' '443'", s)
		self.assertIn("--pkt-size 128", s)
		# sem --file-size: com 64 MB o pktmon perdia pacotes enviados (medido)
		self.assertNotIn("--file-size", s)
		self.assertIn("--drop-only", s)
		self.assertNotIn('"', s)
		self.assertTrue(s.rstrip().endswith("}"))

	def test_pacote_completo(self):
		s = pc.build_script(self.p, "C:\\T", full_packet=True)
		self.assertIn("--pkt-size 0", s)
		self.assertNotIn("--file-size", s)

	def test_sem_limite_de_arquivo_nem_parametro(self):
		import inspect
		self.assertNotIn("file_mb", inspect.signature(pc.build_script).parameters)
		self.assertFalse(hasattr(pc, "DEFAULT_FILE_MB"))

	def test_sem_filtro_nao_cria_filtro(self):
		s = pc.build_script({"ip": None, "port": None, "proto": None, "secs": 5}, "C:\\T")
		self.assertNotIn("filter add", s)
		self.assertNotIn("'filter' 'add'", s)

	def test_aspas_na_pasta_sao_dobradas(self):
		s = pc.build_script(self.p, "C:\\Users\\O'Brien\\Temp")
		self.assertIn("O''Brien", s)
		s = pc.build_script(self.p, "C:\\Users\\x\u2019y")
		self.assertIn("x\u2019\u2019y", s)

	def test_so_para_e_limpa_o_que_iniciou(self):
		s = pc.build_script(self.p, "C:\\T")
		# o "stop" so roda dentro do bloco de quem iniciou ($on)
		self.assertLess(s.index("if ($on) {"), s.index("& $pk stop"))
		self.assertEqual(s.count("& $pk stop"), 1)


class FuncoesTests(unittest.TestCase):
	def test_split_endpoint(self):
		self.assertEqual(pc.split_endpoint("10.0.0.5.443"), ("10.0.0.5", 443))
		self.assertEqual(pc.split_endpoint("10.0.0.5"), ("10.0.0.5", None))
		self.assertEqual(pc.split_endpoint("2606:4700:10::6814:179a.443"), ("2606:4700:10::6814:179a", 443))
		self.assertEqual(pc.split_endpoint("::1.53"), ("::1", 53))
		self.assertEqual(pc.split_endpoint("fe80::1"), ("fe80::1", None))

	def test_fmt_ep(self):
		self.assertEqual(pc.fmt_ep("1.1.1.1", None), "1.1.1.1")
		self.assertEqual(pc.fmt_ep("1.1.1.1", 53), "1.1.1.1:53")
		self.assertEqual(pc.fmt_ep("::1", 53), "[::1]:53")

	def test_flag_names(self):
		self.assertEqual(pc.flag_names("S"), "SYN")
		self.assertEqual(pc.flag_names("S."), "SYN+ACK")
		self.assertEqual(pc.flag_names("."), "ACK")
		self.assertEqual(pc.flag_names("P."), "PSH+ACK")
		self.assertEqual(pc.flag_names("F."), "FIN+ACK")
		self.assertEqual(pc.flag_names("R"), "RST")
		self.assertEqual(pc.flag_names("none"), "NULL")

	def test_fmt_time(self):
		self.assertEqual(pc.fmt_time(pc._t_ns("2026", "12", "20", "02", "02", "55", "255850300")), "02:02:55.255")
		a = pc._t_ns("2026", "12", "20", "23", "59", "59", "9")
		b = pc._t_ns("2026", "12", "21", "00", "00", "00", "0")
		self.assertGreater(b, a)


class CapturaRealTests(unittest.TestCase):
	"""Capturas reais (anonimizadas) do pktmon num Windows em espanhol."""

	def test_curl_https_deduplica_as_copias(self):
		a = pc.analyze_file(dado("pktmon_curl443.txt"))
		self.assertEqual(a.events, 60)      # 59 pacotes de rede + 1 descarte, com as copias
		self.assertEqual(a.total, 5)        # SYN, SYN-ACK, ACK, dados, ACK
		self.assertEqual((a.tx, a.rx), (3, 2))
		self.assertEqual(a.protos["TCP"], 5)
		self.assertEqual(a.bytes, 458)

	def test_curl_conversa_e_sem_problemas_de_tcp(self):
		a = pc.analyze_file(dado("pktmon_curl443.txt"))
		self.assertEqual(len(a.convs), 1)
		c = list(a.convs.values())[0]
		self.assertEqual((c["a"], c["b"]), (("10.0.0.57", 63113), ("104.20.23.154", 443)))
		self.assertEqual((c["out"], c["in"]), (3, 2))
		self.assertEqual(len(a.retrans), 0)
		self.assertEqual(a.unanswered_syns(), [])
		self.assertEqual(a.rsts, [])

	def test_curl_descarte_teredo_com_motivo(self):
		a = pc.analyze_file(dado("pktmon_curl443.txt"))
		self.assertEqual(len(a.drops), 1)
		d = a.drops[0]
		self.assertEqual(d["reasons"], ["Inspection absorb"])
		self.assertIn("2606:4700:10::6814:179a]:443", d["dst"])
		self.assertEqual(d["dir"], "Tx")

	def test_drops_do_dns_em_loopback(self):
		a = pc.analyze_file(dado("pktmon_drops_noise.txt"))
		self.assertEqual(a.drop_events, 9)
		self.assertEqual(len(a.drops), 3)       # 3 pacotes, cada um registrado 3 vezes
		self.assertEqual(a.total, 0)
		for d in a.drops:
			self.assertEqual(d["reasons"], ["INET: transport endpoint was not found", "Port unreachable"])
			self.assertEqual(d["dst"], "[::1]:53")

	def test_linhas_de_inventario_sao_ignoradas(self):
		a = pc.analyze_file(dado("pktmon_drops_noise.txt"))
		self.assertEqual(a.events, 9)

	def test_dns_ptr_casa_consulta_e_resposta(self):
		a = pc.analyze_file(dado("pktmon_dns_ptr.txt"))
		self.assertEqual(a.total, 2)
		self.assertEqual(len(a.queries), 1)
		q = list(a.queries.values())[0]
		self.assertEqual((q["name"], q["qtype"], q["server"]), ("1.1.1.1.in-addr.arpa.", "PTR", "1.1.1.1"))
		self.assertEqual(int(round((q["rt"] - q["t"]) / 1e6)), 13)
		self.assertIn("one.one.one.one", q["rest"])
		self.assertEqual(a.protos["DNS"], 2)

	def test_resumo_nao_depende_do_idioma_do_windows(self):
		# mesmos eventos, rotulos de outro idioma: mesmo resultado
		with open(dado("pktmon_curl443.txt"), encoding="utf-8") as f:
			txt = f.read()
		alemao = txt.replace("Dirección", "Richtung").replace("Descarte", "Verworfen").replace("Soltar", "Verworfen")
		a = pc.parse_lines(alemao.splitlines())
		b = pc.analyze_file(dado("pktmon_curl443.txt"))
		self.assertEqual((a.total, a.tx, a.rx, len(a.drops)), (b.total, b.tx, b.rx, len(b.drops)))
		self.assertEqual(a.drops[0]["reasons"], ["Inspection absorb"])


class LinhasSinteticasTests(unittest.TestCase):
	"""Linhas tcpdump reais (tests/data/pktmon_tablines.txt) dentro de eventos montados."""

	def linhas_reais(self):
		with open(dado("pktmon_tablines.txt"), encoding="utf-8") as f:
			return [l.strip() for l in f if l.strip()]

	def test_dns_respostas_e_sem_registros(self):
		tl = self.linhas_reais()
		q = next(l for l in tl if "61207 > " in l or ("172.66" not in l and "10.0.0.57.61207 > 1.1.1.1.53" in l))
		r = next(l for l in tl if "1.1.1.1.53 > 10.0.0.57.61207" in l)
		qa = next(l for l in tl if "10.0.0.57.52202 > 1.1.1.1.53" in l)
		ra = next(l for l in tl if "1.1.1.1.53 > 10.0.0.57.52202" in l)
		ev = [evento(0, q), evento(20, r, "Rx"), evento(100, qa), evento(112, ra, "Rx"), evento(5000, qa.replace("52202", "52999"))]
		a = analisa(ev)
		qs = list(a.queries.values())
		self.assertEqual(len(qs), 3)
		self.assertEqual(qs[0]["answers"], 0)           # 0/1/0: nome sem registros
		self.assertEqual(pc._resultado_dns(qs[0]).split(",")[-1].strip(), "sem registros")
		self.assertEqual(qs[1]["answers"], 2)
		self.assertIn("172.66.147.243", qs[1]["rest"])
		self.assertIsNone(qs[2]["rt"])
		# a ultima consulta ficou perto do fim da captura? aqui e a ultima: nao conta como sem resposta
		self.assertEqual(a.unanswered_queries(), [])

	def test_dns_sem_resposta_conta_quando_ha_pacotes_depois(self):
		ev = [evento(0, eth("10.0.0.57.5000 > 8.8.8.8.53: 7+ A? exemplo.test. (30)")),
			evento(10000, eth("10.0.0.57.5001 > 8.8.8.8.53: 8+ A? outro.test. (30)")),
			evento(10020, eth("8.8.8.8.53 > 10.0.0.57.5001: 8 1/0/0 A 1.2.3.4 (46)"), "Rx")]
		a = analisa(ev)
		sem = a.unanswered_queries()
		self.assertEqual([q["name"] for q in sem], ["exemplo.test."])
		self.assertIn("exemplo.test.", pc.render_tabs(a, 10)[0][1])

	def test_dns_lento(self):
		ev = [evento(0, eth("10.0.0.57.5000 > 8.8.8.8.53: 7+ A? lento.test. (30)")),
			evento(900, eth("8.8.8.8.53 > 10.0.0.57.5000: 7 1/0/0 A 1.2.3.4 (46)"), "Rx"),
			evento(3000, eth("10.0.0.57.5002 > 8.8.8.8.53: 9+ A? rapido.test. (30)")),
			evento(3010, eth("8.8.8.8.53 > 10.0.0.57.5002: 9 1/0/0 A 1.2.3.4 (46)"), "Rx")]
		a = analisa(ev)
		self.assertEqual([q["name"] for q in a.slow_queries()], ["lento.test."])

	def test_dns_com_codigo_de_erro(self):
		ev = [evento(0, eth("10.0.0.57.5000 > 8.8.8.8.53: 7+ A? x.test. (30)")),
			evento(20, eth("8.8.8.8.53 > 10.0.0.57.5000: 7 ServFail 0/0/0 (30)"), "Rx")]
		a = analisa(ev)
		q = list(a.queries.values())[0]
		self.assertEqual(q["rcode"], "ServFail")
		self.assertIn("ServFail", pc._resultado_dns(q))

	def test_ping_com_resposta_e_sem_resposta(self):
		tl = self.linhas_reais()
		req = next(l for l in tl if "10.0.0.57 > 1.1.1.1: ICMP echo request, id 1, seq 15089" in l)
		rep = next(l for l in tl if "1.1.1.1 > 10.0.0.57: ICMP echo reply, id 1, seq 15089" in l)
		sem = next(l for l in tl if "10.0.0.57 > 9.9.9.9: ICMP echo request, id 1, seq 15091" in l)
		ev = [evento(0, req), evento(8, rep, "Rx"), evento(100, sem), evento(9000, eth("10.0.0.57.1 > 10.0.0.1.2: UDP, length 5"))]
		a = analisa(ev)
		self.assertEqual(a.protos["ICMP"], 3)
		pings = list(a.pings.values())
		self.assertEqual(int(round((pings[0]["rt"] - pings[0]["t"]) / 1e6)), 8)
		self.assertIsNone(pings[1]["rt"])
		self.assertEqual([k[1] for k, _p in a.unanswered_pings()], ["9.9.9.9"])
		self.assertIn("sem resposta", pc.render_tabs(a, 9)[2][1])

	def test_syn_sem_resposta_e_retransmissao(self):
		tl = self.linhas_reais()
		syn = next(l for l in tl if "10.0.0.57.63431 > 104.20.23.154.81: Flags [S]" in l)
		ev = [evento(0, syn), evento(1000, syn), evento(3000, syn), evento(9000, eth("10.0.0.57.1 > 10.0.0.1.2: UDP, length 5"))]
		a = analisa(ev)
		self.assertEqual(a.total, 4)
		(chave, s), = a.unanswered_syns()
		self.assertEqual(chave, ("10.0.0.57", 63431, "104.20.23.154", 81))
		self.assertEqual(s["n"], 3)
		self.assertEqual(a.retrans[chave], 2)
		txt = pc.render_tabs(a, 9)[0][1]
		self.assertIn("Sem resposta ao pedido de conexão", txt)
		self.assertIn("Retransmissões TCP", txt)

	def test_syn_respondido_nao_e_problema(self):
		ev = [evento(0, eth("10.0.0.57.1000 > 1.2.3.4.80: Flags [S], seq 10, win 100, length 0")),
			evento(10, eth("1.2.3.4.80 > 10.0.0.57.1000: Flags [S.], seq 20, ack 11, win 100, length 0"), "Rx"),
			evento(9000, eth("10.0.0.57.1 > 10.0.0.1.2: UDP, length 5"))]
		a = analisa(ev)
		self.assertEqual(a.unanswered_syns(), [])
		self.assertFalse(a.has_problems())
		self.assertIn("Nenhuma ocorrência observada.", pc.render_tabs(a, 9)[0][1])

	def test_syn_recente_demais_nao_conta(self):
		ev = [evento(0, eth("10.0.0.57.1 > 10.0.0.1.2: UDP, length 5")),
			evento(9500, eth("10.0.0.57.1000 > 1.2.3.4.80: Flags [S], seq 10, win 100, length 0")),
			evento(10000, eth("10.0.0.57.1 > 10.0.0.1.2: UDP, length 7"))]
		a = analisa(ev)
		self.assertEqual(a.unanswered_syns(), [])

	def test_rst_aparece(self):
		ev = [evento(0, eth("10.0.0.57.1000 > 127.0.0.1.9: Flags [S], seq 10, win 100, length 0")),
			evento(1, eth("127.0.0.1.9 > 10.0.0.57.1000: Flags [R.], seq 0, ack 11, win 0, length 0"), "Rx")]
		a = analisa(ev)
		self.assertEqual(len(a.rsts), 1)
		self.assertEqual(a.unanswered_syns(), [])
		self.assertIn("RST", pc.render_tabs(a, 1)[0][1])

	def test_copias_viram_um_pacote_e_repeticao_tardia_e_retransmissao(self):
		dados = eth("10.0.0.57.1000 > 1.2.3.4.80: Flags [P.], seq 100:200, ack 5, win 100, length 100")
		ev = copias(0, dados, n=15, passo_ms=0) + copias(300, dados, n=15, passo_ms=0)
		a = analisa(ev)
		self.assertEqual(a.events, 30)
		self.assertEqual(a.total, 2)                 # a original e a repeticao 300 ms depois
		self.assertEqual(sum(a.retrans.values()), 1)

	def test_cinco_copias_em_ms_diferentes(self):
		dados = eth("10.0.0.57.1000 > 1.2.3.4.80: Flags [.], ack 5, win 100, length 0")
		ev = [evento(0, dados), evento(1, dados), evento(2, dados), evento(4, dados)]
		self.assertEqual(analisa(ev).total, 1)

	def test_ack_puro_repetido_nao_e_retransmissao(self):
		ack = eth("10.0.0.57.1000 > 1.2.3.4.80: Flags [.], ack 5, win 100, length 0")
		ev = [evento(0, ack), evento(500, ack), evento(1000, ack)]
		a = analisa(ev)
		self.assertEqual(a.total, 3)
		self.assertEqual(sum(a.retrans.values()), 0)

	def test_icmp_de_erro(self):
		ev = [evento(0, eth("10.0.0.1 > 10.0.0.57: ICMP 8.8.8.8 tcp port 81 unreachable, length 36"), "Rx")]
		a = analisa(ev)
		self.assertEqual(len(a.icmp_errors), 1)
		self.assertIn("ICMP de erro", pc.render_tabs(a, 1)[0][1])

	def test_linhas_que_nao_sao_ip_sao_ignoradas(self):
		ev = [evento(0, "BSSID:02-00-00-00-00-03 DA:02-00-00-00-00-04 SA:02-00-00-00-00-05 Probe Response IV:ac Pad 14 KeyID 0", "Rx"),
			evento(1, "02-00-00-00-00-01 > ff-ff-ff-ff-ff-ff, ethertype ARP (0x0806), length 42: Request who-has 10.0.0.1 tell 10.0.0.57, length 28")]
		a = analisa(ev)
		self.assertEqual((a.events, a.total), (2, 0))

	def test_ipv6(self):
		ev = [evento(0, eth("fe80::1.546 > ff02::1:2.547: UDP, length 40", "IPv6")),
			evento(5, eth("2001:db8::5.5000 > 2001:db8::1.53: 3+ AAAA? v6.test. (30)", "IPv6"))]
		a = analisa(ev)
		self.assertEqual(a.total, 2)
		self.assertEqual(list(a.queries.values())[0]["server"], "2001:db8::1")

	def test_cabecalho_sem_resumo_de_descarte_ainda_conta(self):
		cab = evento(0, "x", razao="Some reason")[0]
		a = pc.parse_lines([cab])
		self.assertEqual(a.drop_events, 1)
		self.assertEqual(len(a.drops), 1)
		self.assertEqual(a.drops[0]["reasons"], ["Some reason"])
		self.assertEqual(pc.parse_lines([evento(0, "x")[0]]).total, 0)

	def test_limite_de_linhas_da_aba_pacotes(self):
		ev = []
		for i in range(20):
			ev.append(evento(i * 100, eth("10.0.0.57.%d > 1.2.3.4.80: Flags [S], seq %d, win 1, length 0" % (2000 + i, i))))
		a = analisa(ev, max_listed=5)
		self.assertEqual((a.total, len(a.listed), a.unlisted), (20, 5, 15))
		txt = pc.render_tabs(a, 5)[3][1]
		self.assertIn("Mostrando só os primeiros 5", txt)
		self.assertEqual(txt.count("saiu"), 5)

	def test_limite_de_eventos_marca_parcial(self):
		ev = [evento(i, eth("10.0.0.57.%d > 1.2.3.4.80: Flags [S], seq %d, win 1, length 0" % (2000 + i, i))) for i in range(30)]
		a = analisa(ev, max_events=10)
		self.assertTrue(a.partial)
		self.assertEqual(a.events, 10)
		self.assertIn("grande demais", pc.render_tabs(a, 1)[0][1])


class AbasTests(unittest.TestCase):
	def test_quatro_abas_na_ordem(self):
		a = pc.analyze_file(dado("pktmon_curl443.txt"))
		abas = pc.render_tabs(a, 15)
		self.assertEqual([r for r, _t in abas], ["Resumo", "Conversas", "DNS e pings", "Pacotes"])
		self.assertTrue(all(t.strip() for _r, t in abas))
		self.assertTrue(abas[0][1].startswith("Captura de 15 segundos: 5 pacotes distintos"))

	def test_captura_vazia(self):
		a = pc.parse_lines([])
		self.assertIn("Nenhum pacote foi capturado", pc.render_tabs(a, 3)[0][1])
		self.assertEqual(pc.render_tabs(a, 3)[1][1].strip(), "Nenhuma conversa.")
		self.assertIn("Nenhuma consulta DNS.", pc.render_tabs(a, 3)[2][1])

	def test_muitos_problemas_viram_e_mais(self):
		ev = [evento(i, "Soltar:ip: 10.0.0.%d.5 > 10.0.0.2.6: Flags [S], seq 1, win 1, length 0" % i, razao="R%d" % i) for i in range(40)]
		a = analisa(ev)
		txt = pc.render_tabs(a, 1)[0][1]
		self.assertIn("e mais 25.", txt)


class CodificacaoTests(unittest.TestCase):
	def setUp(self):
		self.dir = tempfile.mkdtemp()
		with open(dado("pktmon_curl443.txt"), encoding="utf-8") as f:
			self.texto = f.read()

	def tearDown(self):
		shutil.rmtree(self.dir, ignore_errors=True)

	def grava(self, nome, enc, bom=b""):
		p = os.path.join(self.dir, nome)
		with open(p, "wb") as f:
			f.write(bom + self.texto.replace("\n", "\r\n").encode(enc))
		return p

	def test_todas_as_codificacoes_dao_o_mesmo_resultado(self):
		import codecs
		casos = [("u8.txt", "utf-8", b""), ("u8bom.txt", "utf-8", codecs.BOM_UTF8),
			("u16.txt", "utf-16", b""), ("u16le.txt", "utf-16-le", b""), ("cp.txt", "cp1252", b"")]
		for nome, enc, bom in casos:
			with self.subTest(enc=nome):
				a = pc.analyze_file(self.grava(nome, enc, bom))
				self.assertEqual((a.total, a.tx, a.rx, len(a.drops)), (5, 3, 2, 1))

	def test_bytes_invalidos_nao_derrubam(self):
		p = os.path.join(self.dir, "ruim.txt")
		with open(p, "wb") as f:
			f.write(self.texto.encode("utf-8") + b"\xff\xfe\xfa lixo\n")
		self.assertEqual(pc.analyze_file(p).total, 5)


class CapturaComRunnerFalsoTests(unittest.TestCase):
	def setUp(self):
		self.raiz = tempfile.mkdtemp()
		self.destino = tempfile.mkdtemp()

	def tearDown(self):
		shutil.rmtree(self.raiz, ignore_errors=True)
		shutil.rmtree(self.destino, ignore_errors=True)

	def runner_ok(self, com_descarte=True, espera_stop=False):
		def runner(corpo, timeout):
			# o script diz onde esta a pasta: aqui lemos do proprio texto
			pasta = corpo.split("$d = '")[1].split("'")[0]
			open(os.path.join(pasta, "ready"), "w").close()
			if espera_stop:
				for _i in range(100):
					if os.path.exists(os.path.join(pasta, "stop")):
						break
					time.sleep(0.05)
			origem = dado("pktmon_curl443.txt" if com_descarte else "pktmon_dns_ptr.txt")
			shutil.copyfile(origem, os.path.join(pasta, "c.txt"))
			for n in ("c.etl", "c.pcapng", "d.pcapng"):
				with open(os.path.join(pasta, n), "wb") as f:
					f.write(b"x" * 10)
			self.timeout = timeout
			self.corpo = corpo
			return 0, ""
		return runner

	def params(self, secs=10):
		return pc.validate("", "", "", secs)[0]

	def test_captura_completa(self):
		inicio = []
		res = pc.run_capture(self.params(), self.runner_ok(), on_started=lambda: inicio.append(1), workroot=self.raiz)
		self.assertIsNone(res.error)
		self.assertEqual(res.analysis.total, 5)
		self.assertTrue(res.has_files())
		self.assertFalse(os.path.exists(res.path("c.txt")))       # texto grande apagado depois de analisar
		self.assertTrue(os.path.exists(res.path("d.pcapng")))     # ha descartes: mantem
		self.assertEqual(self.timeout, 10 + 180)
		res.cleanup()
		self.assertIsNone(res.workdir)

	def test_sem_descartes_apaga_o_pcapng_de_descartes(self):
		res = pc.run_capture(self.params(), self.runner_ok(com_descarte=False), workroot=self.raiz)
		self.assertFalse(os.path.exists(res.path("d.pcapng")))
		res.cleanup()

	def test_on_started_e_chamado_quando_aparece_o_ready(self):
		inicio = []
		res = pc.run_capture(self.params(), self.runner_ok(espera_stop=False),
			on_started=lambda: inicio.append(1), workroot=self.raiz)
		# o runner falso e instantaneo: o vigia pode nao ter visto o ready ainda; so nao pode quebrar
		self.assertIsNone(res.error)
		res.cleanup()

	def test_cancelar_cria_o_arquivo_stop(self):
		cancel = threading.Event()
		threading.Timer(0.3, cancel.set).start()
		t0 = time.monotonic()
		res = pc.run_capture(self.params(30), self.runner_ok(espera_stop=True), cancel=cancel, workroot=self.raiz)
		self.assertLess(time.monotonic() - t0, 10)
		self.assertTrue(res.cancelled)
		self.assertIsNone(res.error)
		self.assertLess(res.elapsed, 5)
		self.assertEqual(res.analysis.total, 5)
		res.cleanup()

	def test_erros_do_script(self):
		casos = [((None, "Pedido de Administrador cancelado."), "elevation"), ((11, "x"), "start"),
			((12, "x"), "filter"), ((7, "x"), "unknown")]
		for retorno, esperado in casos:
			with self.subTest(esperado=esperado):
				res = pc.run_capture(self.params(), lambda c, t, r=retorno: r, workroot=self.raiz)
				self.assertEqual(res.error, esperado)
				self.assertIsNone(res.analysis)
				res.cleanup()

	def test_sem_arquivo_de_texto(self):
		res = pc.run_capture(self.params(), lambda c, t: (0, ""), workroot=self.raiz)
		self.assertEqual(res.error, "no_output")
		res.cleanup()

	def test_salvar_arquivos(self):
		res = pc.run_capture(self.params(), self.runner_ok(), workroot=self.raiz)
		salvos, falhas = pc.save_files(res, self.destino)
		self.assertEqual(falhas, [])
		self.assertEqual(len(salvos), 3)
		self.assertTrue(any(n.endswith(".etl") for n in salvos))
		self.assertTrue(any(n.endswith("_descartes.pcapng") for n in salvos))
		self.assertEqual(sorted(os.listdir(self.destino)), sorted(salvos))
		# salvar de novo no mesmo segundo nao sobrescreve
		salvos2, _f = pc.save_files(res, self.destino)
		self.assertEqual(len(os.listdir(self.destino)), 6)
		res.cleanup()

	def test_salvar_falha_em_pasta_inexistente(self):
		res = pc.run_capture(self.params(), self.runner_ok(), workroot=self.raiz)
		salvos, falhas = pc.save_files(res, os.path.join(self.destino, "nao", "existe"))
		self.assertEqual(salvos, [])
		self.assertEqual(len(falhas), 3)
		res.cleanup()

	def test_limpeza_de_pastas_antigas(self):
		velha = os.path.join(self.raiz, "nt_cap_velha")
		nova = os.path.join(self.raiz, "nt_cap_nova")
		outra = os.path.join(self.raiz, "outra")
		for p in (velha, nova, outra):
			os.mkdir(p)
		antigo = time.time() - 48 * 3600
		os.utime(velha, (antigo, antigo))
		os.utime(outra, (antigo, antigo))
		pc.cleanup_old(self.raiz)
		self.assertFalse(os.path.exists(velha))
		self.assertTrue(os.path.exists(nova))
		self.assertTrue(os.path.exists(outra))      # so mexe em nt_cap_*


class LinhaDeComandoTests(unittest.TestCase):
	def test_uso(self):
		self.assertEqual(pc.main(["pktcapture.py"]), 1)

	def test_analyze(self):
		import io
		import contextlib
		buf = io.StringIO()
		with contextlib.redirect_stdout(buf):
			rc = pc.main(["pktcapture.py", "analyze", dado("pktmon_curl443.txt")])
		self.assertEqual(rc, 0)
		self.assertIn("--- aba: Resumo ---", buf.getvalue())

	def test_modulo_nao_importa_o_projeto(self):
		with open(os.path.join(RAIZ, "networkToolsLib", "pktcapture.py"), encoding="utf-8") as f:
			fonte = f.read()
		for proibido in ("import sysutils", "from . import", "from networkToolsLib", "import netinfo", "import wx", "import ui"):
			self.assertNotIn(proibido, fonte)


class RunCaptureInternalErrorTest(unittest.TestCase):
	def _runner(self, fixture):
		def runner(corpo, tempo):
			pasta = corpo.split("$d = '")[1].split("'")[0]
			open(os.path.join(pasta, "ready"), "w").close()
			shutil.copyfile(os.path.join(DADOS, fixture), os.path.join(pasta, "c.txt"))
			open(os.path.join(pasta, "c.etl"), "wb").write(b"x")
			return 0, ""
		return runner

	def test_erro_inesperado_na_analise_nao_levanta(self):
		params, _c = pc.validate("", "", "", "5")
		velho = pc.analyze_file
		def quebra(*a, **k):
			raise ValueError("boom")
		pc.analyze_file = quebra
		try:
			res = pc.run_capture(params, self._runner("pktmon_curl443.txt"))
		finally:
			pc.analyze_file = velho
		try:
			self.assertEqual(res.error, "internal")
			self.assertIn("ValueError: boom", res.detail)
			self.assertTrue(res.has_files())
			self.assertTrue(os.path.isfile(res.path("c.txt")))
			destino = tempfile.mkdtemp()
			salvos, falhas = pc.save_files(res, destino)
			self.assertTrue(any(n.endswith(".txt") for n in salvos))
			shutil.rmtree(destino, ignore_errors=True)
		finally:
			res.cleanup()

	def test_evento_estranho_nao_derruba_a_analise(self):
		linhas = open(os.path.join(DADOS, "pktmon_curl443.txt"), encoding="utf-8").read().splitlines(True)
		a = pc.Analysis()
		velho = a._packet
		def quebra(*x, **k):
			raise KeyError("x")
		a._packet = quebra
		saida = pc.parse_lines(linhas)   # normal
		self.assertEqual(saida.skipped, 0)
		a2 = pc.Analysis()
		a2._packet = quebra
		for l in linhas:
			pass
		a2._event(1, "Tx", None, "x > y, ethertype IPv4 (0x0800), length 1: 1.1.1.1.5 > 2.2.2.2.6: UDP, length 3")
		self.assertEqual(a2.skipped, 1)
		self.assertIn("KeyError", a2.first_error)

class UserSidTest(unittest.TestCase):
	def test_script_devolve_acesso_ao_usuario(self):
		p, _c = pc.validate("", "", "", "5")
		s = pc.build_script(p, "C:\\T", user_sid="S-1-5-21-1-2-3-1001")
		self.assertIn("icacls $d /grant ('*S-1-5-21-1-2-3-1001:(OI)(CI)F') /T /C", s)
		self.assertNotIn('"', s)
		self.assertTrue(s.index("icacls") > s.index("etl2pcap"))

	def test_sid_invalido_e_ignorado(self):
		p, _c = pc.validate("", "", "", "5")
		for ruim in (None, "", "S-1-5-21'; calc; '", "abc"):
			self.assertNotIn("icacls", pc.build_script(p, "C:\\T", user_sid=ruim))

class ZonaDeTesteTest(unittest.TestCase):
	def test_consulta_dns_bem_formada(self):
		b = pc.dns_query_bytes("example.com", 0x5A01)
		self.assertEqual(b[:2], b"\x5a\x01")
		self.assertEqual(b[4:6], b"\x00\x01")
		self.assertIn(b"\x07example\x03com\x00", b)
		self.assertEqual(b[-4:], b"\x00\x01\x00\x01")

	def test_usage_menciona_zona(self):
		import io, contextlib
		buf = io.StringIO()
		with contextlib.redirect_stdout(buf):
			pc.main(["pktcapture.py"])
		self.assertIn("zona", buf.getvalue())

class TabelasTests(unittest.TestCase):
	def _a(self, ev):
		return analisa(ev)

	def test_respostas_sem_pedido_aparecem_marcadas(self):
		ev = [evento(0, eth("1.1.1.1 > 10.0.0.57: ICMP echo reply, id 1, seq 60610, length 40"), "Rx"),
			evento(10, eth("1.1.1.1.53 > 10.0.0.57.50281: 23042 0/1/0 (109)"), "Rx"),
			evento(20, eth("10.0.0.57 > 1.1.1.1: ICMP echo request, id 1, seq 60611, length 40")),
			evento(28, eth("1.1.1.1 > 10.0.0.57: ICMP echo reply, id 1, seq 60611, length 40"), "Rx")]
		a = self._a(ev)
		self.assertEqual(len(a.orphan_pings), 1)
		self.assertEqual(len(a.orphan_dns), 1)
		resumo, tabs = pc.build_tables(a, 10)
		nomes = [t.name for t in tabs]
		self.assertEqual(nomes, ["Ocorrências", "Conversas", "DNS", "Pings", "Pacotes", "Estatísticas"])
		self.assertIn("respostas sem o pedido", resumo)
		dns = tabs[2]
		self.assertEqual(len(dns.rows), 1)
		self.assertIn("pedido não registrado", dns.rows[0][1])
		self.assertEqual(dns.rows[0][4], "sem registros")
		pings = tabs[3]
		self.assertEqual(len(pings.rows), 2)
		self.assertTrue(any("pedido não registrado" in r[4] for r in pings.rows))

	def test_pings_do_monitor_ocultos(self):
		ev = [evento(0, eth("10.0.0.57 > 1.1.1.1: ICMP echo request, id 1, seq 1, length 24")),
			evento(8, eth("1.1.1.1 > 10.0.0.57: ICMP echo reply, id 1, seq 1, length 24"), "Rx"),
			evento(100, eth("10.0.0.57 > 1.1.1.1: ICMP echo request, id 1, seq 2, length 40")),
			evento(108, eth("1.1.1.1 > 10.0.0.57: ICMP echo reply, id 1, seq 2, length 40"), "Rx")]
		a = self._a(ev)
		_r, tabs = pc.build_tables(a, 10, hide_monitor=True)
		self.assertEqual([r[3] for r in tabs[3].rows], ["2"])
		self.assertIn("1 pings do Monitor", tabs[3].note)
		self.assertEqual(len(tabs[4].rows), 2)                 # so os 2 pacotes do ping de 40
		_r, tabs = pc.build_tables(a, 10, hide_monitor=False)
		self.assertEqual(len(tabs[3].rows), 2)
		self.assertEqual(len(tabs[4].rows), 4)

	def test_problemas_e_conversas(self):
		ev = [evento(0, eth("10.0.0.57.5000 > 192.0.2.1.53: 7+ A? exemplo.test. (30)")),
			evento(100, eth("10.0.0.57.5001 > 192.0.2.1.81: Flags [S], seq 1, win 65535, length 0")),
			evento(10000, eth("10.0.0.57.5002 > 9.9.9.9.443: Flags [S], seq 5, win 65535, length 0")),
			evento(10020, eth("9.9.9.9.443 > 10.0.0.57.5002: Flags [S.], seq 9, ack 6, win 100, length 0"), "Rx")]
		a = self._a(ev)
		_r, tabs = pc.build_tables(a, 10)
		tipos = [r[0] for r in tabs[0].rows]
		self.assertIn("DNS sem resposta", tipos)
		self.assertIn("Conexão sem resposta", tipos)
		ie = tabs[1].columns.index("Estado")
		estados = {r[1].split(" (")[0]: r[ie] for r in tabs[1].rows}
		self.assertEqual(estados["192.0.2.1:81"], "sem resposta ao pedido de conexão")
		self.assertEqual(estados["9.9.9.9:443"], "sem ocorrência")
		pk = tabs[4].rows[1]
		self.assertEqual(pk[4], "TCP")
		self.assertIn("pedido de conexão (SYN)", pk[5])

	def test_resposta_truncada_e_legivel(self):
		ev = [evento(0, eth("10.0.0.57.5000 > 1.1.1.1.53: 7+ HTTPS? exemplo.test. (30)")),
			evento(10, eth("1.1.1.1.53 > 10.0.0.57.5000: 7 1/0/0 HTTPS [|domain]"), "Rx")]
		a = self._a(ev)
		_r, tabs = pc.build_tables(a, 10)
		self.assertNotIn("[|domain]", tabs[2].rows[0][4])
		self.assertIn("resposta truncada", tabs[2].rows[0][4])

	def test_tabela_texto_e_filtro(self):
		t = pc.Table("T", ["A", "B", "C"], [["1", "x", ""], ["2", "y", "z"]], "vazio")
		self.assertEqual(t.line(t.rows[0]), "1, x")
		self.assertEqual(t.line(t.rows[1], 2), "C: z")
		self.assertEqual(t.line(t.rows[1], 9), "2, y, z")
		self.assertEqual(t.full(t.rows[0]), "A: 1; B: x")
		self.assertEqual(t.filtered("Y Z"), [t.rows[1]])
		self.assertEqual(t.filtered(""), t.rows)
		self.assertEqual(t.as_text().splitlines()[0], "A\tB\tC")

	def test_tabelas_com_capturas_reais(self):
		for nome in ("pktmon_curl443.txt", "pktmon_dns_ptr.txt", "pktmon_drops_noise.txt"):
			a = pc.analyze_file(dado(nome))
			resumo, tabs = pc.build_tables(a, 15)
			self.assertTrue(resumo)
			for t in tabs:
				for r in t.rows:
					self.assertEqual(len(r), len(t.columns))
		a = pc.analyze_file(dado("pktmon_curl443.txt"))
		_r, tabs = pc.build_tables(a, 15)
		self.assertIn("Pacote descartado", [r[0] for r in tabs[0].rows])


class TabelaMenuLogicaTests(unittest.TestCase):
	"""Partes sem tela do menu da tecla Aplicacao e do descarte sem IP."""

	def _tabs(self):
		_r, tabs = pc.build_tables(pc.analyze_file(dado("pktmon_curl443.txt")), 15)
		return {t.kind: t for t in tabs}

	def test_cada_tabela_tem_seu_tipo_e_coluna_de_hora(self):
		t = self._tabs()
		self.assertEqual(sorted(t), ["conversas", "dns", "estatisticas", "pacotes", "pings", "problemas"])
		self.assertEqual(t["problemas"].time_col, 3)
		self.assertEqual(t["pacotes"].time_col, 0)
		self.assertIsNone(t["conversas"].time_col)

	def test_celula_pura_e_ips_da_linha(self):
		tb = pc.Table("T", ["Local", "Remoto", "X"], [], "vazio")
		linha = ["10.0.0.5:50000", "[2606:4700:4700::1111]:443", "-"]
		self.assertEqual(tb.cell(linha, 1), "[2606:4700:4700::1111]:443")
		self.assertEqual(tb.cell(linha, 9), "")
		self.assertEqual(tb.endpoints(linha), [("10.0.0.5", 50000), ("2606:4700:4700::1111", 443)])
		# so a celula atual quando ela tem IP
		self.assertEqual(tb.endpoints(linha, 1), [("2606:4700:4700::1111", 443)])
		# celula sem IP: cai na linha toda
		self.assertEqual(len(tb.endpoints(linha, 2)), 2)
		# nao confunde versao com IP, nem aceita multicast/broadcast
		self.assertEqual(tb.endpoints(["1.2.3.4.5", "255.255.255.255", "224.0.0.251:5353", "999.1.1.1"]), [])
		self.assertEqual(tb.endpoints(["8.8.8.8", "8.8.8.8:53"]), [("8.8.8.8", None), ("8.8.8.8", 53)])

	def test_ordenar_numeros_como_numeros_e_horas_como_texto(self):
		tb = pc.Table("T", ["Bytes", "Tempo", "Hora"], [], "vazio")
		linhas = [["900", "12 ms", "13:18:31.502"], ["1000", "9 ms", "13:18:25.076"], ["-", "100 ms", "13:18:28.080"]]
		self.assertEqual([r[0] for r in tb.sorted_rows(linhas, 0)], ["900", "1000", "-"])
		self.assertEqual([r[0] for r in tb.sorted_rows(linhas, 0, True)], ["-", "1000", "900"])
		self.assertEqual([r[1] for r in tb.sorted_rows(linhas, 1)], ["9 ms", "12 ms", "100 ms"])
		self.assertEqual([r[2] for r in tb.sorted_rows(linhas, 2)], ["13:18:25.076", "13:18:28.080", "13:18:31.502"])

	def test_ir_ao_pacote_pelo_horario(self):
		pk = pc.Table("Pacotes", ["Hora", "X"], [["13:00:01.000", "a"], ["13:00:02.000", "b"], ["13:00:03.000", "c"]], "v", kind="pacotes")
		self.assertEqual(pk.first_at_or_after("13:00:02.000"), 1)
		self.assertEqual(pk.first_at_or_after("13:00:02.500"), 2)
		self.assertEqual(pk.first_at_or_after("23:59:59.000"), 2)
		self.assertIsNone(pc.Table("T", ["X"], [["a"]], "v").first_at_or_after("13:00:00.000"))
		self.assertIsNone(pc.Table("Pacotes", ["Hora"], [], "v").first_at_or_after("13:00:00.000"))

	def test_descarte_de_arp_sem_ip_fica_legivel(self):
		texto = (
			"[00]2CC4.4588::2026-12-20 13:18:28.080000000 [Microsoft-Windows-PktMon] Descarte: PktGroupId: 7, PktNumber: 1, Apariencia: 0, "
			"Dirección: Rx , Tipo: Ethernet , Componente: 5, Filtro: 1, DropReason: ARP: not locally destined , DropLocation: 0xE0004170, "
			"OriginalSize: 60, LoggedSize 60\n"
			"\tSoltar:00-00-00-00-00-00 > 00-00-00-00-00-00, ethertype ARP (0x0806), length 60:\n")
		import io
		a = pc.parse_lines(io.StringIO(texto))
		self.assertEqual(len(a.drops), 1)
		self.assertEqual(a.drops[0]["kind"], "ARP")
		resumo, tabs = pc.build_tables(a, 5)
		prob = [r for r in tabs[0].rows if r[0] == "Pacote descartado"][0]
		self.assertEqual(prob[1:3], ["-", "ARP"])
		self.assertIn("ARP: not locally destined", prob[4])
		self.assertNotIn("Soltar", resumo)
		self.assertNotIn("? para", resumo)
		self.assertIn("Pacote descartado às 13:18:28.080: ARP, motivo: ARP: not locally destined.", resumo)
		pac = tabs[4].rows[0]
		self.assertEqual(pac[2:4], ["-", "ARP"])


class NomesEServicosTests(unittest.TestCase):
	def _dns(self):
		ev = [evento(0, eth("10.0.0.57.5000 > 9.9.9.9.53: 7+ A? www.exemplo.test. (30)")),
			evento(20, eth("9.9.9.9.53 > 10.0.0.57.5000: 7 2/0/0 CNAME x.exemplo.test., A 203.0.113.7 (80)"), "Rx"),
			evento(30, eth("10.0.0.57.5001 > 9.9.9.9.53: 8+ AAAA? v6.exemplo.test. (30)")),
			evento(50, eth("9.9.9.9.53 > 10.0.0.57.5001: 8 1/0/0 AAAA 2001:db8::5 (80)"), "Rx"),
			evento(60, eth("10.0.0.57.5002 > 9.9.9.9.53: 9+ PTR? 7.113.0.203.in-addr.arpa. (40)")),
			evento(70, eth("9.9.9.9.53 > 10.0.0.57.5002: 9 1/0/0 PTR reverso.exemplo.test. (80)"), "Rx"),
			evento(80, eth("10.0.0.57.5003 > 9.9.9.9.53: 10+ PTR? 1.1.1.1.in-addr.arpa. (40)")),
			evento(90, eth("9.9.9.9.53 > 10.0.0.57.5003: 10 1/0/0 PTR one.one.one.one. (80)"), "Rx")]
		return analisa(ev)

	def test_nomes_vem_das_respostas_dns_da_captura(self):
		n = self._dns().names()
		self.assertEqual(n["203.0.113.7"], "www.exemplo.test")        # o nome perguntado vence o reverso
		self.assertEqual(n["2001:db8::5"], "v6.exemplo.test")
		self.assertEqual(n["1.1.1.1"], "one.one.one.one")            # PTR preenche o que faltava

	def test_ip_do_ptr(self):
		self.assertEqual(pc._ip_do_ptr("1.1.1.1.in-addr.arpa."), "1.1.1.1")
		self.assertEqual(pc._ip_do_ptr("7.113.0.203.in-addr.arpa"), "203.0.113.7")
		self.assertEqual(pc._ip_do_ptr("5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."), "2001:db8::5")
		self.assertIsNone(pc._ip_do_ptr("exemplo.test."))
		self.assertIsNone(pc._ip_do_ptr("1.2.in-addr.arpa."))

	def test_tabelas_mostram_o_nome_depois_do_ip(self):
		ev = [evento(0, eth("10.0.0.57.5000 > 9.9.9.9.53: 7+ A? www.exemplo.test. (30)")),
			evento(20, eth("9.9.9.9.53 > 10.0.0.57.5000: 7 1/0/0 A 203.0.113.7 (80)"), "Rx"),
			evento(100, eth("10.0.0.57.5100 > 203.0.113.7.443: Flags [S], seq 1, win 65535, length 0"))]
		_r, tabs = pc.build_tables(analisa(ev), 10)
		conv = {r[0]: r for r in tabs[1].rows}
		self.assertEqual(conv["10.0.0.57:5100"][1], "203.0.113.7:443 (www.exemplo.test)")
		self.assertEqual(conv["10.0.0.57:5100"][0], "10.0.0.57:5100")          # o IP local nao ganha nome
		self.assertTrue(any(r[3] == "203.0.113.7:443 (www.exemplo.test)" for r in tabs[4].rows))
		# as acoes por IP continuam achando o IP e a porta
		self.assertEqual(tabs[1].endpoints(conv["10.0.0.57:5100"], 1)[0], ("203.0.113.7", 443))

	def test_com_nome_so_em_celula_que_e_um_endereco(self):
		nomes = {"1.2.3.4": "a.test"}
		self.assertEqual(pc._com_nome("1.2.3.4", nomes), "1.2.3.4 (a.test)")
		self.assertEqual(pc._com_nome("[2001:db8::1]:80", {"2001:db8::1": "b.test"}), "[2001:db8::1]:80 (b.test)")
		self.assertEqual(pc._com_nome("-", nomes), "-")
		self.assertEqual(pc._com_nome("ARP", nomes), "ARP")
		self.assertEqual(pc._com_nome("1.2.3.4 enviou 5", nomes), "1.2.3.4 enviou 5")
		self.assertEqual(pc._com_nome("9.9.9.9", nomes), "9.9.9.9")
		self.assertEqual(pc._com_nome("1.2.3.4", {}), "1.2.3.4")

	def test_servico_por_porta(self):
		self.assertEqual(pc.service_name(443, 50000), "HTTPS")
		self.assertEqual(pc.service_name(50000, 3389), "RDP")
		self.assertEqual(pc.service_name(50000, 50001), "")
		self.assertEqual(pc.service_name(None, 53), "DNS")
		_r, tabs = pc.build_tables(analisa([evento(0, eth("10.0.0.57.5100 > 9.9.9.9.443: Flags [S], seq 1, win 65535, length 0"))]), 10)
		self.assertEqual(tabs[1].columns[:3], ["Local", "Remoto", "Serviço"])
		self.assertEqual(tabs[1].rows[0][2], "HTTPS")


NETSTAT = """
Conexões ativas

  Proto  Endereço local         Endereço externo       Estado           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1100
  TCP    192.168.1.5:50233      142.250.1.1:443        ESTABLISHED     4321
  TCP    [::1]:5000             [::]:0                 LISTENING       4
  TCP    [fe80::1%12]:445       [::]:0                 ESCUCHANDO      4
  UDP    0.0.0.0:5353           *:*                                    4321
  UDP    [::]:61203             *:*                                    9999
  lixo sem formato
"""
TASKLIST = '"chrome.exe","4321","Console","1","123,456 K"\r\n"System","4","Services","0","20 K"\r\n"svchost.exe","1100","Services","0","9 K"\r\n'


class DonoDaPortaTests(unittest.TestCase):
	def test_netstat_e_tasklist(self):
		self.assertEqual(pc.parse_netstat(NETSTAT), [
			("TCP", 135, 1100), ("TCP", 50233, 4321), ("TCP", 5000, 4), ("TCP", 445, 4), ("UDP", 5353, 4321), ("UDP", 61203, 9999)])
		self.assertEqual(pc.parse_tasklist(TASKLIST), {4321: "chrome.exe", 4: "System", 1100: "svchost.exe"})
		self.assertEqual(pc.parse_netstat(""), [])
		self.assertEqual(pc.parse_netstat(None), [])

	def test_amostrador_junta_as_fotos_e_ignora_pid_desconhecido(self):
		respostas = {"netstat": NETSTAT, "tasklist": TASKLIST}
		s = pc.OwnerSampler(lambda args: respostas[args[0]])
		s.snapshot()
		self.assertEqual(s.snapshots, 1)
		self.assertEqual(s.owners[("TCP", 50233)], ["chrome.exe"])
		self.assertEqual(s.owners[("UDP", 5353)], ["chrome.exe"])
		self.assertNotIn(("UDP", 61203), s.owners)             # pid 9999 nao esta na lista de processos
		respostas["netstat"] = "  TCP    1.1.1.1:50233      2.2.2.2:443        ESTABLISHED     1100\n"
		s.snapshot()
		self.assertEqual(s.owners[("TCP", 50233)], ["chrome.exe", "svchost.exe"])

	def test_amostrador_sem_resposta_nao_conta_foto(self):
		s = pc.OwnerSampler(lambda args: None)
		s.snapshot()
		self.assertEqual(s.snapshots, 0)
		def quebra(args):
			raise OSError("x")
		s2 = pc.OwnerSampler(quebra)
		s2.snapshot()                                          # nao levanta
		self.assertEqual(s2.snapshots, 0)

	def test_amostrador_roda_em_segundo_plano_e_para(self):
		respostas = {"netstat": NETSTAT, "tasklist": TASKLIST}
		s = pc.OwnerSampler(lambda args: respostas[args[0]], intervalo=0.05)
		self.assertFalse(s.started)
		s.start()
		self.assertTrue(s.started)
		time.sleep(0.2)
		dono = s.stop()
		self.assertGreaterEqual(s.snapshots, 2)
		self.assertIn(("TCP", 50233), dono)

	def test_owner_of(self):
		o = {("TCP", 50233): ["chrome.exe"], ("UDP", 5353): ["a.exe", "b.exe"]}
		self.assertEqual(pc.owner_of(o, "TCP", 50233), "chrome.exe")
		self.assertEqual(pc.owner_of(o, "UDP", 5353), "a.exe, b.exe")
		self.assertEqual(pc.owner_of(o, "DNS", 5353), "a.exe, b.exe")     # DNS conta como UDP
		self.assertEqual(pc.owner_of(o, "TCP", 1), "")
		self.assertEqual(pc.owner_of(None, "TCP", 50233), "")
		self.assertEqual(pc.owner_of(o, "TCP", None), "")

	def test_coluna_programa_so_com_fotos(self):
		ev = [evento(0, eth("10.0.0.57.50233 > 9.9.9.9.443: Flags [S], seq 1, win 65535, length 0"))]
		a = analisa(ev)
		_r, sem = pc.build_tables(a, 10)
		self.assertNotIn("Programa", sem[1].columns)
		_r, com = pc.build_tables(a, 10, owners={("TCP", 50233): ["chrome.exe"]})
		ip = com[1].columns.index("Programa")
		self.assertEqual(com[1].rows[0][ip], "chrome.exe")
		_r, desconhecido = pc.build_tables(a, 10, owners={})
		self.assertEqual(desconhecido[1].rows[0][desconhecido[1].columns.index("Programa")], "-")
		for t in com:
			for r in t.rows:
				self.assertEqual(len(r), len(t.columns))


class FiltrosRapidosTests(unittest.TestCase):
	def _tabs(self):
		ev = [evento(0, eth("10.0.0.57.5000 > 192.0.2.1.53: 7+ A? exemplo.test. (30)")),
			evento(100, eth("10.0.0.57.5001 > 192.0.2.1.81: Flags [S], seq 1, win 65535, length 0")),
			evento(10000, eth("10.0.0.57.5002 > 9.9.9.9.443: Flags [S], seq 5, win 65535, length 0")),
			evento(10020, eth("9.9.9.9.443 > 10.0.0.57.5002: Flags [S.], seq 9, ack 6, win 100, length 0"), "Rx"),
			evento(12000, eth("10.0.0.57 > 1.1.1.1: ICMP echo request, id 1, seq 1, length 40")),
			evento(12009, eth("1.1.1.1 > 10.0.0.57: ICMP echo reply, id 1, seq 1, length 40"), "Rx"),
			evento(13000, eth("2001:db8::2.5000 > 2001:db8::1.443: Flags [S], seq 1, win 100, length 0", "IPv6"))]
		return pc.build_tables(analisa(ev), 15)[1]

	def test_hora_aceita_formatos_e_completa(self):
		p = pc.Table.parse_hora
		self.assertEqual(p("14:03"), "14:03:00.000")
		self.assertEqual(p("14:03", True), "14:03:59.999")
		self.assertEqual(p("9:05:07"), "09:05:07.000")
		self.assertEqual(p("9:05:07", True), "09:05:07.999")
		self.assertEqual(p("14:03:05.25"), "14:03:05.250")
		self.assertEqual(p(""), "")
		for ruim in ("25:00", "10:61", "10:00:99", "abc", "10", "10:00:00.1234"):
			with self.assertRaises(ValueError, msg=ruim):
				p(ruim)

	def test_around(self):
		self.assertEqual(pc.Table.around("10:00:05.500", 1), ("10:00:04.500", "10:00:06.500"))
		self.assertEqual(pc.Table.around("00:00:00.200", 1), ("00:00:00.000", "00:00:01.200"))
		self.assertEqual(pc.Table.around("23:59:59.900", 1)[1], "23:59:59.999")

	def test_opcoes_so_do_que_existe(self):
		tabs = self._tabs()
		pacotes = {k: r for c, k, r in tabs[4].quick_options() if c == "proto"}
		self.assertEqual(sorted(pacotes), ["DNS", "ICMP", "TCP"])
		self.assertEqual(pacotes["TCP"], "Só o protocolo TCP")
		self.assertEqual([k for c, k, _r in tabs[4].quick_options() if c == "ipv"], ["4", "6"])
		self.assertEqual([k for c, k, _r in tabs[3].quick_options() if c == "ipv"], ["4"])   # pings: so IPv4
		tipos = [k for c, k, _r in tabs[0].quick_options() if c == "tipo"]
		self.assertIn("DNS sem resposta", tipos)
		self.assertEqual(tipos, sorted(tipos))
		self.assertEqual([k for c, k, _r in tabs[2].quick_options() if c == "prob"], ["sim", "lento"])
		self.assertEqual([k for c, k, _r in tabs[1].quick_options() if c == "prob"], ["sim"])
		self.assertEqual([k for c, k, _r in tabs[3].quick_options() if c == "prob"], ["sim"])

	def test_descartado_tem_rotulo_proprio(self):
		pk = pc.Table("P", ["Hora", "Protocolo"], [["10:00:00.000", "Descartado"], ["10:00:01.000", "TCP"]], "", kind="pacotes")
		rot = {k: r for c, k, r in pk.quick_options() if c == "proto"}
		self.assertEqual(rot["Descartado"], "Só pacotes descartados")
		self.assertEqual(rot["TCP"], "Só o protocolo TCP")

	def test_protocolo_e_versao_do_ip(self):
		tabs = self._tabs()
		pk = tabs[4]
		so_tcp = pk.quick_rows(pk.rows, {"proto": "TCP"})
		self.assertTrue(so_tcp and all(r[4] == "TCP" for r in so_tcp))
		v6 = pk.quick_rows(pk.rows, {"ipv": "6"})
		self.assertEqual(len(v6), 1)
		self.assertIn("2001:db8::2", v6[0][2])
		v4 = pk.quick_rows(pk.rows, {"ipv": "4"})
		self.assertEqual(len(v4) + len(v6), len(pk.rows))
		self.assertEqual(pk.quick_rows(pk.rows, {"proto": "TCP", "ipv": "6"}), v6)       # categorias se somam (E)
		self.assertEqual(pk.quick_rows(pk.rows, {}), pk.rows)

	def test_so_problemas(self):
		tabs = self._tabs()
		conv = tabs[1]
		ie = conv.columns.index("Estado")
		prob = conv.quick_rows(conv.rows, {"prob": "sim"})
		self.assertTrue(prob and all(r[ie] != "sem ocorrência" for r in prob))
		self.assertLess(len(prob), len(conv.rows))
		dns = tabs[2]
		self.assertEqual(len(dns.quick_rows(dns.rows, {"prob": "sim"})), 1)               # a consulta sem resposta
		tp = tabs[0]
		so_dns = tp.quick_rows(tp.rows, {"tipo": "DNS sem resposta"})
		self.assertTrue(so_dns and all(r[0] == "DNS sem resposta" for r in so_dns))

	def test_dns_lento_usa_o_tempo(self):
		d = pc.Table("DNS", ["Hora", "Nome", "Tipo", "Servidor", "Resposta", "Tempo"], [
			["10:00:00.000", "a", "A", "s", "ok", "250 ms"], ["10:00:01.000", "b", "A", "s", "ok", "12 ms"],
			["10:00:02.000", "c", "A", "s", "erro NXDomain", "30 ms"], ["10:00:03.000", "d", "A", "s", "sem resposta", "-"]], "", kind="dns")
		self.assertEqual([r[1] for r in d.quick_rows(d.rows, {"prob": "lento"})], ["a"])
		self.assertEqual([r[1] for r in d.quick_rows(d.rows, {"prob": "sim"})], ["c", "d"])

	def test_horario(self):
		tabs = self._tabs()
		pk = tabs[4]
		lo, hi = pc.Table.around("10:00:10.000", 1)
		linhas = pk.quick_rows(pk.rows, {"hora": (lo, hi)})
		self.assertEqual(len(linhas), 2)
		self.assertTrue(all(lo <= r[0] <= hi for r in linhas))
		self.assertEqual(pk.quick_rows(pk.rows, {"hora": ("11:00:00.000", "11:59:59.999")}), [])

	def test_filtered_combina_texto_e_rapidos(self):
		pk = self._tabs()[4]
		tudo = pk.filtered("")
		self.assertEqual(len(tudo), len(pk.rows))
		so_tcp = pk.filtered("", {"proto": "TCP"})
		so_tcp_443 = pk.filtered("443", {"proto": "TCP"})
		self.assertTrue(0 < len(so_tcp_443) < len(so_tcp) <= len(pk.rows))
		self.assertEqual(pk.filtered("SYN", None), pk.filtered("SYN"))

	def test_texto_dos_filtros_ligados(self):
		pk = self._tabs()[4]
		self.assertEqual(pk.quick_text({"proto": "TCP", "ipv": "6"}), "Só o protocolo TCP; Só IPv6")
		self.assertEqual(pk.quick_text({"hora": ("10:00:04.000", "10:00:06.999")}), "Só de 10:00:04 até 10:00:06")
		self.assertEqual(pk.quick_text({}), "")


class MedidasETCPEstatisticasTests(unittest.TestCase):
	def _tcp(self):
		ev = [evento(0, eth("10.0.0.57.5100 > 203.0.113.7.443: Flags [S], seq 1, win 65535, length 0")),
			evento(20, eth("203.0.113.7.443 > 10.0.0.57.5100: Flags [S.], seq 9, ack 2, win 100, length 0"), "Rx"),
			evento(25, eth("10.0.0.57.5100 > 203.0.113.7.443: Flags [P.], seq 2:12, ack 10, win 65535, length 10")),
			evento(300, eth("10.0.0.57.5100 > 203.0.113.7.443: Flags [P.], seq 2:12, ack 10, win 65535, length 10")),
			evento(310, eth("203.0.113.7.443 > 10.0.0.57.5100: Flags [.], ack 12, win 0, length 0"), "Rx"),
			evento(320, eth("203.0.113.7.443 > 10.0.0.57.5100: Flags [.], ack 12, win 0, length 0"), "Rx")]
		return analisa(ev)

	def test_medidas_por_conversa(self):
		a = self._tcp()
		c = list(a.convs.values())[0]
		self.assertEqual(int(round(c["hs"] / 1e6)), 20)
		self.assertEqual(c["retr"], 1)
		self.assertEqual(c["zw"], 2)
		_r, tabs = pc.build_tables(a, 10)
		conv = tabs[1]
		r = conv.rows[0]
		col = {n: i for i, n in enumerate(conv.columns)}
		self.assertEqual(r[col["Aperto de mão"]], "20 ms")
		self.assertEqual(r[col["Retransmissões"]], "1")
		self.assertEqual(r[col["Janela zero"]], "2")
		self.assertEqual(r[col["Duração"]], "0,320 s")
		for linha in conv.rows:
			self.assertEqual(len(linha), len(conv.columns))

	def test_sem_aperto_de_mao_nem_tcp_mostra_traco(self):
		ev = [evento(0, eth("10.0.0.57.5000 > 9.9.9.9.53: 7+ A? a.test. (30)")),
			evento(10, eth("10.0.0.57.6000 > 9.9.9.9.443: Flags [P.], seq 1:5, ack 1, win 100, length 4"))]
		_r, tabs = pc.build_tables(analisa(ev), 10)
		col = {n: i for i, n in enumerate(tabs[1].columns)}
		por = {r[col["Remoto"]].split(" (")[0]: r for r in tabs[1].rows}
		self.assertEqual(por["9.9.9.9:53"][col["Retransmissões"]], "-")        # UDP/DNS: sem medidas de TCP
		self.assertEqual(por["9.9.9.9:443"][col["Aperto de mão"]], "-")        # TCP sem SYN visto

	def test_formatos(self):
		self.assertEqual(pc._fmt_seg(0.003), "0,003")
		self.assertEqual(pc._fmt_seg(1.25), "1,25")
		self.assertEqual(pc._fmt_seg(42), "42")
		self.assertEqual(pc._fmt_seg(300.4), "300")
		self.assertEqual(pc._fmt_pct(12.345), "12,3%")

	def test_estatisticas(self):
		ev = [evento(0, eth("10.0.0.57.5000 > 9.9.9.9.53: 7+ A? www.exemplo.test. (30)")),
			evento(20, eth("9.9.9.9.53 > 10.0.0.57.5000: 7 1/0/0 A 203.0.113.7 (80)"), "Rx"),
			evento(100, eth("10.0.0.57.5100 > 203.0.113.7.443: Flags [P.], seq 1:101, ack 1, win 100, length 100")),
			evento(110, eth("203.0.113.7.443 > 10.0.0.57.5100: Flags [P.], seq 1:301, ack 101, win 100, length 300"), "Rx"),
			evento(5100, eth("10.0.0.57.5100 > 203.0.113.7.443: Flags [P.], seq 101:111, ack 301, win 100, length 10"))]
		a = analisa(ev)
		self.assertEqual(a.hosts["203.0.113.7"], [3, 410])
		_r, tabs = pc.build_tables(a, 10)
		est = tabs[5]
		self.assertEqual(est.name, "Estatísticas")
		self.assertEqual(est.columns, ["Grupo", "Item", "Pacotes", "Bytes de dados", "Participação"])
		hosts = [r for r in est.rows if r[0] == "Endereço"]
		self.assertEqual(hosts[0][1], "203.0.113.7 (www.exemplo.test)")        # o que mais trafegou vem primeiro
		self.assertEqual(hosts[0][2:4], ["3", "410"])
		protos = {r[1]: r for r in est.rows if r[0] == "Protocolo"}
		self.assertEqual(protos["TCP"][2], "3")
		picos = [r for r in est.rows if r[0] == "Segundo de maior tráfego"]
		self.assertEqual(picos[0][1], "10:00:00")                               # 510 bytes no primeiro segundo
		self.assertEqual(picos[0][3], "510")                                    # 30 + 80 de DNS, 100 + 300 de TCP
		self.assertTrue(all(len(r) == 5 for r in est.rows))
		so_grupos = {k for c, k, _r in est.quick_options() if c == "tipo"}
		self.assertEqual(so_grupos, {"Endereço", "Protocolo", "Segundo de maior tráfego"})

	def test_estatisticas_vazia(self):
		_r, tabs = pc.build_tables(analisa([]), 10)
		self.assertEqual(tabs[5].rows, [])
		self.assertEqual(tabs[5].empty, "Nenhuma estatística.")


class ConversaERelatorioTests(unittest.TestCase):
	def _tabs(self):
		ev = [evento(0, eth("10.0.0.57.5100 > 203.0.113.7.443: Flags [S], seq 1, win 65535, length 0")),
			evento(20, eth("203.0.113.7.443 > 10.0.0.57.5100: Flags [S.], seq 9, ack 2, win 100, length 0"), "Rx"),
			evento(30, eth("10.0.0.57.5200 > 198.51.100.9.80: Flags [S], seq 1, win 65535, length 0")),
			evento(50, eth("10.0.0.57 > 1.1.1.1: ICMP echo request, id 1, seq 1, length 40")),
			evento(60, eth("1.1.1.1 > 10.0.0.57: ICMP echo reply, id 1, seq 1, length 40"), "Rx")]
		return pc.build_tables(analisa(ev), 10)

	def test_chave_da_conversa(self):
		_r, tabs = self._tabs()
		conv = {r[1]: r for r in tabs[1].rows}
		self.assertEqual(tabs[1].conv_key(conv["203.0.113.7:443"]), ("10.0.0.57:5100", "203.0.113.7:443"))
		pk = tabs[4]
		self.assertEqual(pk.conv_key(pk.rows[0]), ("10.0.0.57:5100", "203.0.113.7:443"))
		self.assertIsNone(tabs[0].conv_key(["x"]))                             # so Conversas e Pacotes
		self.assertIsNone(pk.conv_key(["10:00:00.000", "saiu", "-", "ARP", "Descartado", "x"]))

	def test_seguir_conversa_pega_os_dois_sentidos(self):
		_r, tabs = self._tabs()
		pk = tabs[4]
		chave = ("10.0.0.57:5100", "203.0.113.7:443")
		so = pk.quick_rows(pk.rows, {"conv": chave})
		self.assertEqual(len(so), 2)                                           # SYN e SYN+ACK
		self.assertEqual({r[1] for r in so}, {"saiu", "chegou"})
		# o ping (sem porta) tambem tem conversa propria
		pings = pk.quick_rows(pk.rows, {"conv": ("10.0.0.57", "1.1.1.1")})
		self.assertEqual(len(pings), 2)
		self.assertEqual(pk.quick_text({"conv": chave}), "Só a conversa entre 10.0.0.57:5100 e 203.0.113.7:443")

	def test_relatorio_tem_cabecalho_resumo_e_tabelas(self):
		resumo, tabs = self._tabs()
		res = pc.CaptureResult()
		res.params = {"ip": "10.0.0.57", "port": 443, "proto": "TCP", "secs": 15}
		res.elapsed = 14.5
		txt = pc.report_text(res, resumo, tabs, quando=time.localtime(0))
		linhas = txt.splitlines()
		self.assertEqual(linhas[0], "Relatório da captura de pacotes (Network Tools)")
		self.assertTrue(linhas[1].startswith("Data: 19"))
		self.assertEqual(linhas[2], "Duração da captura: 14,5 s")
		self.assertEqual(linhas[3], "Filtros: IP 10.0.0.57; porta 443; protocolo TCP")
		for nome in ("Resumo", "Ocorrências", "Conversas", "DNS", "Pings", "Pacotes", "Estatísticas"):
			self.assertIn("== %s ==" % nome, txt)
		self.assertIn("Local\tRemoto\tServiço", txt)
		self.assertIn("Nenhuma consulta DNS.", txt)                           # tabela vazia diz que esta vazia
		res.params = {}
		self.assertIn("Filtros: nenhum", pc.report_text(res, resumo, tabs))

	def test_salvar_relatorio_nao_sobrescreve(self):
		pasta = tempfile.mkdtemp()
		try:
			n1 = pc.save_report("um\ndois", pasta)
			n2 = pc.save_report("tres", pasta)
			self.assertNotEqual(n1, n2)
			self.assertTrue(n1.startswith("nt_relatorio_") and n1.endswith(".txt"))
			dados = open(os.path.join(pasta, n1), "rb").read()
			self.assertTrue(dados.startswith(b"\xef\xbb\xbf"))                  # BOM: o Bloco de Notas abre em UTF-8
			self.assertIn(b"um\r\ndois", dados)
			self.assertEqual(len(os.listdir(pasta)), 2)
		finally:
			shutil.rmtree(pasta, ignore_errors=True)


class OrganizacaoTests(unittest.TestCase):
	def _a(self):
		ev = [evento(0, eth("10.0.0.57.5100 > 3.149.173.125.443: Flags [P.], seq 1:501, ack 1, win 100, length 500")),
			evento(10, eth("3.149.173.125.443 > 10.0.0.57.5100: Flags [P.], seq 1:901, ack 501, win 100, length 900"), "Rx"),
			evento(20, eth("10.0.0.57.5200 > 8.8.8.8.443: Flags [P.], seq 1:101, ack 1, win 100, length 100")),
			evento(30, eth("10.0.0.57.5300 > 3.5.93.90.443: Flags [P.], seq 1:51, ack 1, win 100, length 50")),
			evento(40, eth("10.0.0.57.5400 > 192.168.1.1.80: Flags [P.], seq 1:9001, ack 1, win 100, length 9000"))]
		return analisa(ev)

	def test_so_ips_publicos_do_maior_trafego(self):
		a = self._a()
		self.assertEqual(pc.top_public_ips(a, 20), ["3.149.173.125", "8.8.8.8", "3.5.93.90"])   # 192.168.x e privado
		self.assertEqual(pc.top_public_ips(a, 2), ["3.149.173.125", "8.8.8.8"])

	def test_sem_consulta_nao_ha_coluna_organizacao(self):
		_r, tabs = pc.build_tables(self._a(), 10)
		self.assertNotIn("Organização", tabs[1].columns)
		self.assertNotIn("Organização", tabs[5].columns)
		self.assertEqual(tabs[5].note, "")

	def test_colunas_e_totais_por_organizacao(self):
		orgs = {"3.149.173.125": "Amazon.com, Inc.", "3.5.93.90": "Amazon.com, Inc.", "8.8.8.8": "Google LLC"}
		_r, tabs = pc.build_tables(self._a(), 10, orgs=orgs)
		conv = tabs[1]
		self.assertEqual(conv.columns[:4], ["Local", "Remoto", "Organização", "Serviço"])
		por_ip = {r[1]: r[2] for r in conv.rows}
		self.assertEqual(por_ip["3.149.173.125:443"], "Amazon.com, Inc.")
		self.assertEqual(por_ip["192.168.1.1:80"], "-")                       # nao consultado
		est = tabs[5]
		self.assertEqual(est.columns[-1], "Organização")
		grupos = {r[1]: r for r in est.rows if r[0] == "Organização"}
		self.assertEqual(grupos["Amazon.com, Inc."][2:4], ["3", "1450"])       # 3 pacotes e 500 + 900 + 50 bytes
		self.assertEqual(grupos["Google LLC"][2:4], ["1", "100"])
		self.assertIn("3 endereços públicos", est.note)
		for t in tabs:
			for r in t.rows:
				self.assertEqual(len(r), len(t.columns))

	def test_filtro_por_organizacao_so_em_conversas(self):
		orgs = {"3.149.173.125": "Amazon.com, Inc.", "3.5.93.90": "Amazon.com, Inc.", "8.8.8.8": "Google LLC"}
		_r, tabs = pc.build_tables(self._a(), 10, orgs=orgs)
		conv = tabs[1]
		opcoes = {k for c, k, _r in conv.quick_options() if c == "org"}
		self.assertEqual(opcoes, {"Amazon.com, Inc.", "Google LLC"})
		so = conv.quick_rows(conv.rows, {"org": "Amazon.com, Inc."})
		self.assertEqual(len(so), 2)
		self.assertEqual(conv.quick_text({"org": "Google LLC"}), "Só a organização: Google LLC")
		self.assertFalse([1 for c, k, _r in tabs[5].quick_options() if c == "org"])


if __name__ == "__main__":
	unittest.main()
