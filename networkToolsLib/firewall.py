# -*- coding: utf-8 -*-
# Coleta e acoes de firewall/portas (netstat, tasklist, netsh advfirewall).
# Mesma regra de netinfo.py: nada aqui depende de wx/gui/ui do NVDA - cada
# funcao recebe entradas simples e devolve dados (str, dict, list, tupla).
# Quem decide como mostrar/perguntar ao usuario e globalPlugins/networkTools.py.

import re
import json
import csv
import io
import ntpath
import socket
import contextlib

from . import regexes as rx
from .sysutils import run, run_rc

# Prefixo usado por padrao no NOME SUGERIDO de toda regra criada por este
# complemento (o usuario pode trocar o nome livremente no dialogo de
# criacao). Serve para deixar claro, para quem olhar o Firewall do
# Windows depois, que aquela regra veio do Network Tools - a tela de
# Remover Regra usa isto so para ORDENAR a lista (regras proprias
# primeiro), nao mais para filtrar o que aparece nela.
RULE_PREFIX = "NetworkTools - "

# Os 7 primeiros campos de cada regra em "netsh advfirewall firewall show
# rule" vem sempre nesta ORDEM (Enabled, Direction, Profiles, Grouping,
# LocalIP, RemoteIP, Protocol). Os ROTULOS mudam de idioma conforme o
# Windows, mas a ORDEM nao muda - entao extraimos cada valor pela POSICAO
# da linha dentro do bloco, nao pelo texto do rotulo. Depois do Protocol a
# estrutura VARIA: regras TCP/UDP trazem LocalPort e RemotePort; regras com
# Protocol "Any" nao trazem nenhuma das duas; regras ICMP trazem linhas de
# tipo/codigo. Por isso o fim do bloco e lido de TRAS para frente (a ultima
# linha e a Action e a anterior e o Edge traversal) - ver _parse_valores.
_CAMPOS_CABECALHO = ["enabled", "direction", "profiles", "grouping", "localip",
	"remoteip", "protocol"]

# Protocolos que NAO usam porta (por nome ou numero diferente de 6/17): uma
# regra assim nunca cobre uma porta TCP/UDP.
_PROTOCOLOS_SEM_PORTA = ("ICMP", "IGMP", "GRE", "ESP", "AH", "L2TP", "IPV6",
	"VRRP", "PGM", "SCTP", "OSPF")


def _valor_apos_dois_pontos(linha):
	idx = linha.find(":")
	return linha[idx + 1:].strip() if idx != -1 else ""


# ---------------------------------------------------------------------------
# 1) Portas realmente escutando agora
# ---------------------------------------------------------------------------

def _mapa_pid_processo():
	"""PID -> nome do processo, via tasklist. Le por POSICAO de coluna do
	CSV (0=nome, 1=PID), nao pelo cabecalho (que nao existe aqui por causa
	de /nh) - entao funciona em qualquer idioma do Windows."""
	ok, out = run(["tasklist", "/fo", "csv", "/nh"], timeout=5)
	mapa = {}
	if not ok or not out.strip():
		return mapa
	try:
		linhas = list(csv.reader(io.StringIO(out)))
	except Exception:
		return mapa
	for linha in linhas:
		if len(linha) >= 2 and linha[1].strip().isdigit():
			mapa[int(linha[1].strip())] = linha[0].strip()
	return mapa


def list_listening_ports():
	"""Lista as portas TCP/UDP que tem algo REALMENTE escutando agora,
	junto com o processo responsavel.

	Em vez de tentar reconhecer a palavra "LISTENING" traduzida (que muda
	de idioma: "ESCUTANDO", "ESCUCHANDO", "ECOUTE", "ABHOREN" etc.), usamos
	um sinal estrutural que NAO muda com o idioma: uma linha TCP com
	endereco remoto "0.0.0.0:0" (ou "[::]:0" em IPv6) so existe para um
	socket em modo de escuta - conexoes de verdade sempre mostram um IP
	remoto real. Para UDP nao ha "estado" nenhum no netstat (protocolo sem
	conexao) - todo socket UDP local listado ja esta "escutando" por
	definicao."""
	ok, out = run(["netstat", "-ano"], timeout=10)
	if not ok or not out.strip():
		return []
	pid_map = _mapa_pid_processo()
	achados = []
	for linha in out.splitlines():
		partes = linha.split()
		if not partes:
			continue
		proto = partes[0].upper()
		if proto == "TCP" and len(partes) == 5:
			local, remoto, _, pid_str = partes[1], partes[2], partes[3], partes[4]
			if remoto not in ("0.0.0.0:0", "[::]:0"):
				continue
		elif proto == "UDP" and len(partes) == 4:
			local, remoto, pid_str = partes[1], partes[2], partes[3]
		else:
			continue
		if not pid_str.isdigit():
			continue
		try:
			_addr, porta = local.rsplit(":", 1)
		except ValueError:
			continue
		if not porta.isdigit():
			continue
		pid = int(pid_str)
		achados.append({
			"protocolo": proto,
			"porta": int(porta),
			"endereco_local": local,
			"endereco": _addr.strip("[]"),
			"pid": pid,
			"processo": pid_map.get(pid, "?"),
		})
	# Junta as linhas repetidas (o mesmo par protocolo/porta/pid aparece
	# 2 vezes quando escuta em IPv4 e IPv6, ou em varios IPs). Fica um item
	# por porta, mas "enderecos" guarda TODOS os enderecos em que ela
	# escuta - o teste de conexao precisa saber onde o servico atende.
	por_chave = {}
	unicos = []
	for item in achados:
		chave = (item["protocolo"], item["porta"], item["pid"])
		existente = por_chave.get(chave)
		if existente is None:
			item["enderecos"] = [item["endereco"]]
			por_chave[chave] = item
			unicos.append(item)
		elif item["endereco"] not in existente["enderecos"]:
			existente["enderecos"].append(item["endereco"])
	for item in unicos:
		del item["endereco"]
	unicos.sort(key=lambda i: (i["porta"], i["protocolo"]))
	return unicos


# ---------------------------------------------------------------------------
# 2) Regras de firewall ativas / listagem interna para remocao
# ---------------------------------------------------------------------------

def _proto_normalizado(valor):
	"""Protocolo da regra em maiusculas; os numeros 6 e 17 viram TCP e UDP."""
	v = (valor or "").strip().upper()
	return {"6": "TCP", "17": "UDP"}.get(v, v)


def _protocolo_sem_porta(proto):
	return proto.isdigit() or proto.startswith(_PROTOCOLOS_SEM_PORTA)


def _parse_valores(valores):
	"""Converte os valores (na ordem em que aparecem) de UM bloco de regra
	em um dict, sem depender de a regra ter ou nao as linhas de porta."""
	d = dict(zip(_CAMPOS_CABECALHO, valores[:7]))
	resto = list(valores[7:])
	if resto:
		d["action"] = resto.pop()
	if resto:
		d["edge"] = resto.pop()
	# Sobraram so as linhas entre Protocol e Edge traversal. Porta so
	# existe em TCP/UDP; em "Any" nao ha linha nenhuma e em ICMP as linhas
	# sao de tipo/codigo (nao sao porta).
	if _proto_normalizado(d.get("protocol")) in ("TCP", "UDP"):
		if len(resto) >= 1:
			d["localport"] = resto[0]
		if len(resto) >= 2:
			d["remoteport"] = resto[1]
	return d


def _regra_ativa_por_palavra(valor):
	"""True/False pela palavra do campo Enabled; None se nao reconheci."""
	v = (valor or "").strip().lower()
	if v in rx.DHCP_YES_WORDS:
		return True
	if v in rx.NO_WORDS:
		return False
	return None


def _regras_ativas_com(direction):
	"""{nome_em_minusculas: Enabled} pelo COM, ou {} se indisponivel. Se
	duas regras tem o mesmo nome, so conta ativa se alguma das duas for."""
	mapa = {}
	try:
		with _policy() as pol:
			if pol is None:
				return {}
			dir_com = 1 if direction == "in" else 2
			for r in pol.Rules:
				if int(r.Direction) != dir_com:
					continue
				nome = (r.Name or "").strip().lower()
				mapa[nome] = bool(mapa.get(nome)) or bool(r.Enabled)
	except Exception:
		return {}
	return mapa


def list_firewall_rules(direction="in"):
	"""Le TODAS as regras de firewall na direcao pedida ("in" ou "out"),
	independente de quem as criou (Windows, outro programa, ou este
	complemento). Cada dict traz tambem "any_word": a palavra que este
	Windows usa para "Any" (a mais comum em LocalIP), usada para reconhecer
	o "Any" de LocalPort em idiomas que nao estejam em rx.ANY_WORDS."""
	ok, out = run(
		["netsh", "advfirewall", "firewall", "show", "rule", "name=all", f"dir={direction}"],
		timeout=20,
	)
	if not ok or not out.strip():
		return []
	blocos = re.split(r"\r?\n\s*\r?\n", out.strip())
	regras = []
	for bloco in blocos:
		linhas = [l for l in bloco.splitlines() if l.strip()]
		if not linhas:
			continue
		nome = _valor_apos_dois_pontos(linhas[0])
		if not nome:
			continue
		demais = [l for l in linhas[1:] if not re.match(r"^-{3,}\s*$", l.strip())]
		valores = [_valor_apos_dois_pontos(l) for l in demais]
		d = _parse_valores(valores)
		d["nome"] = nome
		d["ativa"] = _regra_ativa_por_palavra(d.get("enabled"))
		regras.append(d)
	if any(r["ativa"] is None for r in regras):
		# Palavra de "Enabled" de um idioma que nao conheco: pergunta ao COM,
		# que devolve um booleano (por nome e direcao).
		mapa = _regras_ativas_com(direction)
		for r in regras:
			if r["ativa"] is None:
				r["ativa"] = mapa.get(r["nome"].strip().lower()) if mapa else None
	contagem = {}
	for r in regras:
		v = (r.get("localip") or "").strip().lower()
		if v:
			contagem[v] = contagem.get(v, 0) + 1
	any_word = max(contagem, key=contagem.get) if contagem else ""
	for r in regras:
		r["any_word"] = any_word
	return regras


def list_listed_rules(direction, registradas):
	"""Regras para a lista do complemento: todas as ATIVAS mais as
	DESATIVADAS que foram criadas por este complemento (prefixo ou
	registro) - assim uma regra propria desativada continua alcancavel para
	ser ativada de novo ou removida, sem despejar as centenas de regras
	inativas padrao do Windows. Cada dict ja traz "ativa" (bool); as
	proprias vem primeiro entre as inativas, a ordem do netsh e mantida."""
	return [r for r in list_firewall_rules(direction)
		if r.get("ativa") or is_own_rule(r.get("nome"), direction, registradas)]


# Registro das regras criadas por este complemento. O nome da regra e
# livre (o usuario pode trocar o sugerido, que comeca com RULE_PREFIX), entao
# so o prefixo nao basta para saber de onde ela veio: sem isto, uma regra
# criada aqui com um nome proprio seria tratada como "regra do sistema" na
# hora de remover/desativar. O arquivo guarda pares (nome, direcao), e nao
# traz nada alem disso - fica na pasta de configuracao da NVDA.

def _chave_regra(nome, direcao):
	return ((nome or "").strip().lower(), direcao)


def load_own_rules(caminho):
	"""Le o registro de regras proprias. Devolve um conjunto de pares
	(nome_em_minusculas, direcao); arquivo ausente ou ilegivel = vazio."""
	try:
		with open(caminho, "r", encoding="utf-8") as f:
			dados = json.load(f)
		return {_chave_regra(n, d) for n, d in dados if d in ("in", "out")}
	except (OSError, ValueError, TypeError):
		return set()


def _grava_own_rules(caminho, regras):
	with open(caminho, "w", encoding="utf-8") as f:
		json.dump(sorted(regras), f, ensure_ascii=False)


def register_own_rule(caminho, nome, direcao):
	"""Acrescenta (nome, direcao) ao registro. Levanta OSError se nao
	conseguir gravar - quem chama decide o que fazer."""
	regras = load_own_rules(caminho)
	regras.add(_chave_regra(nome, direcao))
	_grava_own_rules(caminho, regras)


def forget_own_rule(caminho, nome, direcao):
	"""Tira (nome, direcao) do registro (a regra foi removida)."""
	regras = load_own_rules(caminho)
	chave = _chave_regra(nome, direcao)
	if chave in regras:
		regras.discard(chave)
		_grava_own_rules(caminho, regras)


def is_own_rule(nome, direcao, registradas):
	"""True se a regra foi criada por este complemento: ou o nome comeca
	com RULE_PREFIX (nome sugerido, mantido), ou ela esta no registro."""
	return (nome or "").startswith(RULE_PREFIX) or _chave_regra(nome, direcao) in registradas


# ---------------------------------------------------------------------------
# 3/4/6) Criar regra de firewall (porta ou programa, entrada ou saida)
# ---------------------------------------------------------------------------

def sugerir_nome_regra(direcao, acao, protocolo=None, porta=None, programa=None):
	"""Monta um nome de regra sugerido (o usuario ve isto pre-preenchido no
	dialogo e pode editar livremente antes de confirmar) a partir do tipo
	de regra e dos valores escolhidos - sempre comecando com RULE_PREFIX,
	a mesma convencao usada desde a primeira versao deste modulo, que
	deixa claro depois, no Firewall do Windows, que a regra veio deste
	complemento."""
	direcao_txt = "Entrada" if direcao == "in" else "Saida"
	acao_txt = "Permitir" if acao == "allow" else "Bloquear"
	if programa:
		# ntpath (nao os.path): o caminho e sempre de Windows, com barra
		# invertida, independente do SO onde este codigo estiver rodando.
		alvo = ntpath.basename(programa.strip('"')) or programa
	else:
		alvo = f"{protocolo} {porta}"
	return f"{RULE_PREFIX}{acao_txt} {direcao_txt} {alvo}"


def add_custom_rule(nome, direcao, acao, protocolo=None, porta=None,
		programa=None, ip_remoto=None, perfis=None, descricao=None):
	"""Cria uma regra de firewall totalmente configuravel. Substitui as
	tres funcoes que existiam antes (add_allow_rule, add_block_rule_port,
	add_block_rule_program) por um unico ponto de montagem do comando
	netsh - as tres faziam basicamente a mesma coisa com pequenas
	variacoes (direcao fixa, acao fixa, porta OU programa), o que so
	duplicava a mesma logica tres vezes.

	Parametros:
	  nome: nome da regra (deve ser unico o bastante para depois remove-la
	        sem afetar outras - ver delete_rule)
	  direcao: "in" ou "out"
	  acao: "allow" ou "block"
	  protocolo + porta: para regra baseada em PORTA (ex.: "TCP", "8080")
	  programa: caminho completo do executavel, para regra baseada em
	        PROGRAMA - informe protocolo/porta OU programa, nao os dois
	  ip_remoto: escopo opcional de origem/destino, no formato aceito
	        pelo proprio netsh (IP unico, CIDR, intervalo, ou lista
	        separada por virgula) - ex.: "192.168.1.10" ou "10.0.0.0/24"
	  perfis: lista com qualquer combinacao de "domain"/"private"/"public";
	        None ou lista vazia = todos os perfis
	  descricao: texto livre opcional, guardado na propria regra do
	        Windows (visivel depois em "netsh advfirewall firewall show
	        rule" ou no Firewall do Windows com Seguranca Avancada)

	Devolve (returncode, saida_do_comando, nome_da_regra_criada)."""
	args = ["netsh", "advfirewall", "firewall", "add", "rule",
		f"name={nome}", f"dir={direcao}", f"action={acao}"]
	if programa:
		args.append(f"program={programa}")
	else:
		args += [f"protocol={protocolo}", f"localport={porta}"]
	if ip_remoto:
		args.append(f"remoteip={ip_remoto}")
	if perfis:
		args.append(f"profile={','.join(perfis)}")
	if descricao:
		args.append(f"description={descricao}")
	rc, out = run_rc(args, timeout=15, admin=True)
	return rc, out, nome


# ---------------------------------------------------------------------------
# 5) Remover regra existente
# ---------------------------------------------------------------------------

def delete_rule(nome, direcao=None):
	"""Remove a(s) regra(s) com o nome dado. Se `direcao` for informada
	("in"/"out"), so remove a regra daquela direcao especifica - importante
	porque, desde que a remocao passou a listar TODAS as regras (e nao so
	as do complemento), o mesmo nome pode existir nas duas direcoes ao
	mesmo tempo, e remover sem especificar direcao apagaria as duas."""
	args = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={nome}"]
	if direcao:
		args.append(f"dir={direcao}")
	return run_rc(args, timeout=15, admin=True)


def set_rule_enabled(nome, direcao, ativar):
	"""Liga ou desliga a regra `nome` da direcao `direcao` ("in"/"out"),
	sem apaga-la. Devolve (rc, saida) como run_rc: o resultado vale pelo
	codigo de saida do netsh. Os valores yes/no do parametro enable= sao
	palavras do proprio netsh e nao mudam com o idioma do Windows."""
	return run_rc([
		"netsh", "advfirewall", "firewall", "set", "rule",
		f"name={nome}", f"dir={direcao}", "new",
		"enable=" + ("yes" if ativar else "no"),
	], timeout=15, admin=True)


# ---------------------------------------------------------------------------
# 6b) O servico do Firewall esta funcionando?
# ---------------------------------------------------------------------------

_RX_SC_STATE = re.compile(
	r":\s*(\d)\s+(STOPPED|START_PENDING|STOP_PENDING|RUNNING|CONTINUE_PENDING|PAUSE_PENDING|PAUSED)\b")


def service_state():
	"""Estado do servico "Windows Defender Firewall" (MpsSvc), via
	"sc query MpsSvc". Devolve "running", "stopped", "pending", "missing"
	(servico inexistente - sc sai com 1060), "denied" (acesso negado, sc
	sai com 5, ex.: bloqueio por GPO) ou None se nao deu para saber (nunca
	assume que esta parado sem certeza). Reconhece o estado pelas
	constantes (RUNNING/STOPPED...) e pelos codigos de saida, que sao os
	mesmos em qualquer idioma do Windows - nao por frases traduzidas."""
	rc, out = run_rc(["sc", "query", "MpsSvc"], timeout=8)
	if rc == 1060:
		return "missing"
	if rc == 5:
		return "denied"
	m = _RX_SC_STATE.search(out or "")
	if not m:
		return None
	estado = m.group(2)
	if estado == "RUNNING":
		return "running"
	if estado == "STOPPED":
		return "stopped"
	return "pending"


# ---------------------------------------------------------------------------
# 7) Status do firewall por perfil
# ---------------------------------------------------------------------------

# Perfis do Firewall do Windows no COM (NET_FW_PROFILE_TYPE2): Dominio,
# Privado e Publico. O mesmo valor sai em "CurrentProfileTypes" (mascara).
_PERFIS_COM = (("domain", 1), ("private", 2), ("public", 4))


@contextlib.contextmanager
def _policy():
	"""Abre a politica do Firewall do Windows pelo COM (HNetCfg.FwPolicy2),
	que devolve numeros e booleanos - nao depende do idioma do Windows como
	o texto do netsh. Usa comtypes, que o NVDA ja traz (o mesmo que o netinfo
	usa para o WMI). Devolve None se o COM nao estiver disponivel ou falhar
	(fora do Windows, politica bloqueada...): quem chama volta ao netsh."""
	com = None
	pol = None
	try:
		import comtypes
		import comtypes.client
		try:
			comtypes.CoInitialize()
			com = comtypes
		except OSError:
			com = None  # a thread ja estava inicializada: so nao desfaz depois
		pol = comtypes.client.CreateObject("HNetCfg.FwPolicy2")
	except Exception:
		pol = None
	try:
		yield pol
	finally:
		if com is not None:
			try:
				com.CoUninitialize()
			except Exception:
				pass


def _com_enabled(pol, perfil):
	"""FirewallEnabled(perfil) do COM, com as duas sintaxes que o comtypes
	aceita para propriedade com parametro."""
	try:
		return bool(pol.FirewallEnabled(perfil))
	except TypeError:
		return bool(pol.FirewallEnabled[perfil])


def _perfis_ativos_com(pol):
	"""Mascara dos perfis em uso agora (CurrentProfileTypes), ou None."""
	try:
		return int(pol.CurrentProfileTypes)
	except Exception:
		return None


def _estado_por_palavra(valor):
	"""True/False se o texto do netsh for uma palavra conhecida de ligado/
	desligado; None se nao reconheci (nunca vira "desligado" por engano)."""
	v = (valor or "").strip().lower()
	if v in rx.ON_WORDS:
		return True
	if v in rx.OFF_WORDS:
		return False
	return None


def firewall_profiles_state():
	"""Le o estado (ligado/desligado/desconhecido) de cada perfil de rede
	(Dominio, Privado, Publico). Cada item: {"perfil": titulo, "id":
	"domain"/"private"/"public" (so se conhecido), "valor_bruto", "ligado":
	True/False/None, "ativo": True se e o perfil em uso agora (None se nao
	sei)}.

	A fonte principal e o COM (FirewallEnabled), que independe do idioma.
	O titulo vem do netsh (ja traduzido pelo Windows); se o netsh falhar, o
	"perfil" vem vazio e quem mostra usa o "id". Sem COM, o estado sai da
	ultima palavra da primeira linha de cada bloco do netsh ("State  ON"),
	conferida contra palavras conhecidas: uma palavra desconhecida da
	"ligado": None, e NAO "desligado" (antes, um idioma nao listado fazia o
	firewall ligado aparecer como Desligado)."""
	ok, out = run(["netsh", "advfirewall", "show", "allprofiles", "state"], timeout=15)
	perfis = []
	if ok and out.strip():
		blocos = re.split(r"\r?\n\s*\r?\n", out.strip())
		for bloco in blocos:
			linhas = [l for l in bloco.splitlines() if l.strip()]
			if len(linhas) < 2:
				continue
			titulo = linhas[0].strip().rstrip(":")
			demais = [l for l in linhas[1:] if not re.match(r"^-{3,}\s*$", l.strip())]
			if not demais:
				continue
			partes = demais[0].strip().split()
			if not partes:
				continue
			valor_bruto = partes[-1]
			perfis.append({"perfil": titulo, "valor_bruto": valor_bruto,
				"ligado": _estado_por_palavra(valor_bruto), "ativo": None})
	try:
		with _policy() as pol:
			if pol is not None:
				ativos = _perfis_ativos_com(pol)
				do_com = []
				for ident, bit in _PERFIS_COM:
					do_com.append((ident, _com_enabled(pol, bit), None if ativos is None else bool(ativos & bit)))
				if len(perfis) == 3:
					for item, (ident, lig, atv) in zip(perfis, do_com):
						item.update(id=ident, ligado=lig, ativo=atv)
				else:
					perfis = [{"perfil": "", "id": ident, "valor_bruto": "ON" if lig else "OFF",
						"ligado": lig, "ativo": atv} for ident, lig, atv in do_com]
	except Exception:
		pass  # COM falhou no meio: fica o que o netsh deu
	return perfis


# ---------------------------------------------------------------------------
# 8) Testar a porta localmente (sem depender de nenhum servico externo)
# ---------------------------------------------------------------------------
#
# Uma versao anterior deste modulo testava a porta "de fora para dentro"
# atraves do site publico canyouseeme.org. Essa abordagem foi retirada de
# proposito: depender de um site de terceiros, sem contrato de API formal
# por tras, e sem controle nenhum sobre bloqueio de IP por excesso de
# requisicoes, e um risco de suporte inaceitavel para um complemento que
# precisa ser estavel (um usuario que rodasse o teste algumas vezes
# poderia passar a receber erro para TODOS os usuarios atras do mesmo IP
# publico, sem que houvesse nada de errado com a rede dele). O teste
# local abaixo cobre o que a maioria dos usuarios realmente precisa
# (confirmar que algo esta escutando e que o firewall do Windows permite
# a porta) sem sair da maquina.

# Portas que a grande maioria dos provedores de internet residenciais
# bloqueia por padrao, no mundo todo, independente de qualquer
# configuracao de firewall ou de roteador do cliente - historicamente
# associadas a compartilhamento de arquivos do Windows (135/137/138/139/445)
# e a envio de e-mail (25), usadas por vírus/worms no passado. Isto e uma
# lista fixa conhecida (nao uma consulta a internet), entao pode ser usada
# como aviso mesmo dentro de um teste 100% local.
PORTAS_COMUMENTE_BLOQUEADAS_PELO_PROVEDOR = {25, 135, 137, 138, 139, 445}


def _eh_any(texto, any_word=""):
	t = (texto or "").strip().lower()
	return t in rx.ANY_WORDS or (bool(any_word) and t == any_word)


def _porta_bate_localport(especificacao, porta, any_word=""):
	"""Confere se `porta` esta coberta pelo campo "LocalPort" de uma regra
	de firewall, que pode vir como um numero unico ("80"), uma lista
	("80,443,8080"), um intervalo ("1000-2000"), uma combinacao dos dois,
	ou a palavra "Any" traduzida conforme o idioma do Windows (ver
	rx.ANY_WORDS e o parametro any_word, a traducao que a propria maquina
	usa). Qualquer OUTRO texto nao numerico ("RPC Dynamic Ports",
	"IPHTTPS", "Teredo Port"...) e uma porta especial do Windows: nao diz
	nada sobre a porta pedida, entao NAO conta como cobertura (tratar como
	"todas as portas" geraria falso "permitido")."""
	texto = (especificacao or "").strip()
	if not texto:
		return False
	if _eh_any(texto, any_word):
		return True
	if not re.fullmatch(r"[\d,\-\s]+", texto):
		return False
	for parte in texto.split(","):
		parte = parte.strip()
		if not parte:
			continue
		if "-" in parte:
			ini, fim = (p.strip() for p in parte.split("-", 1))
			if ini.isdigit() and fim.isdigit() and int(ini) <= porta <= int(fim):
				return True
		elif parte.isdigit() and int(parte) == porta:
			return True
	return False


def normalizar_portas(texto):
	"""Valida e normaliza o campo de porta ao CRIAR uma regra: uma porta
	("8080"), lista ("80,443") ou intervalo ("5000-5010"), como o netsh
	aceita. Devolve o texto normalizado (sem espacos) ou None se invalido
	(porta fora de 1-65535, intervalo invertido, item vazio, mais de 20
	itens)."""
	partes = [p.strip() for p in (texto or "").split(",")]
	if not partes or len(partes) > 20:
		return None
	saida = []
	for p in partes:
		if re.fullmatch(r"\d{1,5}", p):
			if not 1 <= int(p) <= 65535:
				return None
			saida.append(str(int(p)))
		elif re.fullmatch(r"\d{1,5}\s*-\s*\d{1,5}", p):
			ini, fim = (int(x) for x in p.replace(" ", "").split("-"))
			if not (1 <= ini <= fim <= 65535):
				return None
			saida.append(f"{ini}-{fim}")
		else:
			return None
	return ",".join(saida)


def find_matching_active_rule(protocolo, porta, direction="in"):
	"""Procura, entre as regras ATIVAS na direcao pedida, uma que permita
	(acao "Allow"/"Permitir"/etc.) a porta/protocolo informados.

	Distingue dois tipos de regra, porque para o usuario eles significam
	coisas bem diferentes:
	  - regra ESPECIFICA: o campo LocalPort lista um numero/intervalo que
	    inclui a porta pedida (ex.: "54321" ou "50000-60000") - foi feita
	    (por este complemento ou por outro programa) pensando nesta porta.
	  - regra GENERICA: o campo LocalPort e "Any" (ou uma traducao dele) -
	    normalmente criada automaticamente pelo Windows quando um programa
	    (ex.: "Python", um IDE, um jogo) pede permissao de rede pela
	    primeira vez. Ela permite ENTRADA EM QUALQUER PORTA para aquele
	    programa - inclusive a porta pedida, mas nao porque alguem
	    configurou aquela porta especificamente. Encontrar so uma regra
	    dessas nao deve ser lido como "esta porta foi liberada de
	    proposito".

	Uma regra especifica, quando existe, e sempre o resultado mais
	informativo - por isso tem prioridade: so devolvemos uma regra
	generica se nenhuma regra especifica for encontrada.

	Devolve uma tupla (regra_ou_None, especifica_bool). "especifica" so
	tem sentido quando ha uma regra encontrada; e False tanto para "regra
	generica encontrada" quanto para "nenhuma regra encontrada"."""
	protocolo = (protocolo or "").strip().upper()
	porta = int(porta)
	generica = None
	for r in list_firewall_rules(direction):
		if not r.get("ativa"):
			continue
		r_proto = _proto_normalizado(r.get("protocol"))
		campo_porta = (r.get("localport") or "").strip()
		if r_proto in ("TCP", "UDP"):
			if r_proto != protocolo:
				continue
		elif _protocolo_sem_porta(r_proto):
			# ICMP, GRE, ESP... nunca cobrem uma porta TCP/UDP.
			continue
		elif not campo_porta:
			# Protocolo "Any" (qualquer traducao): a regra nao tem linha de
			# porta e cobre todos os protocolos e todas as portas.
			campo_porta = "Any"
		if not _porta_bate_localport(campo_porta, porta, r.get("any_word", "")):
			continue
		acao = (r.get("action") or "").strip().lower()
		if acao not in rx.ALLOW_WORDS:
			continue
		eh_especifica = bool(re.fullmatch(r"[\d,\-\s]+", campo_porta))
		if eh_especifica:
			return r, True
		if generica is None:
			generica = r
	if generica is not None:
		return generica, False
	return None, False


_PROTOCOLOS_COM = {6: "TCP", 17: "UDP", 256: "ANY"}


def _regras_com(pol, direction):
	"""Regras do COM no formato comum da analise de porta (ver
	analyze_port_rules). Propriedades numericas/booleanas: nada depende do
	idioma. Uma regra que o COM nao deixa ler e pulada."""
	dir_com = 1 if direction == "in" else 2
	regras = []
	for r in pol.Rules:
		try:
			if int(r.Direction) != dir_com:
				continue
			proto = _PROTOCOLOS_COM.get(int(r.Protocol), str(int(r.Protocol)))
			portas = (r.LocalPorts or "").strip()
			regras.append({
				"nome": (r.Name or "").strip(),
				"ativa": bool(r.Enabled),
				"acao": "allow" if int(r.Action) == 1 else "block",
				"protocolo": proto,
				"portas": portas if portas and portas != "*" else "Any",
				"perfis": int(r.Profiles),
				"remoto_qualquer": (r.RemoteAddresses or "*").strip() in ("*", ""),
				"programa": bool((r.ApplicationName or "").strip() or (r.ServiceName or "").strip()),
			})
		except Exception:
			continue
	return regras


def _regras_netsh(direction):
	"""Mesmo formato, a partir do netsh (so se o COM falhar). O netsh nao
	mostra o programa da regra (so no modo verbose), entao "programa" fica
	None = desconhecido."""
	regras = []
	for r in list_firewall_rules(direction):
		acao_txt = (r.get("action") or "").strip().lower()
		acao = ("allow" if acao_txt in rx.ALLOW_WORDS
			else "block" if acao_txt in rx.BLOCK_WORDS else None)
		perfis_txt = (r.get("profiles") or "").strip()
		regras.append({
			"nome": r["nome"],
			"ativa": r.get("ativa"),
			"acao": acao,
			"protocolo": _proto_normalizado(r.get("protocol")),
			"portas": (r.get("localport") or "").strip(),
			"perfis": 0x7FFFFFFF if _eh_any(perfis_txt, r.get("any_word", "")) else None,
			"remoto_qualquer": (not (r.get("remoteip") or "").strip()
				or _eh_any(r.get("remoteip"), r.get("any_word", ""))),
			"programa": None,
			"any_word": r.get("any_word", ""),
		})
	return regras


def analyze_port_rules(protocolo, porta, direction="in"):
	"""Diz o que as regras do Firewall do Windows fazem com UMA porta,
	sem afirmar mais do que se sabe. Devolve um dict:

	  "estado": "off" (firewall desligado em todos os perfis em uso),
	            "blocked" (uma regra ATIVA bloqueia a porta, sem restricao),
	            "allowed" (uma regra ativa libera a porta para qualquer
	            programa e qualquer IP remoto, em perfil em uso),
	            "partial" (so ha regras que valem para um programa ou IP
	            remoto especificos - nao da para afirmar a porta toda),
	            "none" (nenhuma regra ativa cobre a porta) ou
	            "unknown" (nao consegui ler as regras).
	  "regra": nome da regra principal (ou None)
	  "especifica": True se a regra lista a porta; False se e generica
	  "restricoes": lista de codigos: "program", "remote", "other_profile",
	            "block_partial", "program_unknown"
	  "fonte": "com" ou "netsh"

	Regras de bloqueio contam (o Windows aplica o bloqueio antes da
	permissao), so valem as ativas, e so as dos perfis em uso agora. Antes,
	so as regras de permissao eram lidas: uma porta bloqueada por regra
	aparecia como "nenhuma regra permitindo", e uma regra restrita a outro
	programa ou IP virava "permitida"."""
	protocolo = (protocolo or "").strip().upper()
	porta = int(porta)
	fonte = "netsh"
	regras = None
	ativos = None
	desligado = False
	try:
		with _policy() as pol:
			if pol is not None:
				regras = _regras_com(pol, direction)
				fonte = "com"
				ativos = _perfis_ativos_com(pol)
				if ativos:
					bits = [bit for _i, bit in _PERFIS_COM if ativos & bit]
					desligado = bool(bits) and not any(_com_enabled(pol, b) for b in bits)
	except Exception:
		regras, fonte, ativos, desligado = None, "netsh", None, False
	if regras is None:
		regras = _regras_netsh(direction)
	resultado = {"estado": "unknown", "regra": None, "especifica": False,
		"restricoes": [], "fonte": fonte}
	if desligado:
		resultado["estado"] = "off"
		return resultado
	if not regras:
		return resultado

	bloqueios, permissoes, parciais, outro_perfil = [], [], [], False
	for r in regras:
		if not r["ativa"] or r["acao"] is None:
			continue
		proto = r["protocolo"]
		campo = (r["portas"] or "").strip()
		if proto in ("TCP", "UDP"):
			if proto != protocolo:
				continue
		elif proto in ("ANY", "") or _eh_any(proto, r.get("any_word", "")):
			campo = campo or "Any"
		else:
			continue  # ICMP, GRE... nao cobrem porta TCP/UDP
		if not _porta_bate_localport(campo or "Any", porta, r.get("any_word", "")):
			continue
		if r["perfis"] is not None and ativos and not (r["perfis"] & ativos):
			outro_perfil = True
			continue
		restr = []
		if r["programa"]:
			restr.append("program")
		elif r["programa"] is None:
			restr.append("program_unknown")
		if not r["remoto_qualquer"]:
			restr.append("remote")
		especifica = bool(re.fullmatch(r"[\d,\-\s]+", campo or ""))
		item = (r["nome"], especifica, restr)
		firme = not [x for x in restr if x in ("program", "remote")]
		if r["acao"] == "block":
			(bloqueios if firme else parciais).append(item + ("block",))
		else:
			(permissoes if firme else parciais).append(item + ("allow",))

	def _ordena(lista):
		return sorted(lista, key=lambda x: not x[1])  # especificas primeiro

	if bloqueios:
		nome, esp, restr, _a = _ordena(bloqueios)[0]
		resultado.update(estado="blocked", regra=nome, especifica=esp)
		return resultado
	if permissoes:
		nome, esp, restr, _a = _ordena(permissoes)[0]
		resultado.update(estado="allowed", regra=nome, especifica=esp, restricoes=restr)
		if any(x[3] == "block" for x in parciais):
			resultado["estado"] = "partial"
			resultado["restricoes"] = ["block_partial"]
		return resultado
	if parciais:
		nome, esp, restr, acao = _ordena(parciais)[0]
		todas = []
		for x in parciais:
			for c in x[2]:
				if c not in todas:
					todas.append(c)
			if x[3] == "block" and "block_partial" not in todas:
				todas.append("block_partial")
		resultado.update(estado="partial", regra=nome, especifica=esp, restricoes=todas)
		return resultado
	resultado["estado"] = "none"
	if outro_perfil:
		resultado["restricoes"] = ["other_profile"]
	return resultado


def _alvos_de_conexao(enderecos):
	"""Enderecos onde o teste de conexao deve tentar, a partir dos enderecos
	em que a porta escuta. "0.0.0.0" e "::" (todos os enderecos) viram o
	loopback correspondente; um IP especifico e testado nele mesmo, porque
	um servico preso a esse IP nao atende em 127.0.0.1. Sem informacao
	nenhuma (nada escutando), usa 127.0.0.1."""
	alvos = []
	for a in enderecos or []:
		a = (a or "").strip()
		if a in ("0.0.0.0", ""):
			a = "127.0.0.1"
		elif a == "::":
			a = "::1"
		if a not in alvos:
			alvos.append(a)
	return alvos or ["127.0.0.1"]


def test_port_local(protocolo, porta, timeout=2):
	"""Testa uma porta usando SOMENTE informacoes e conexoes locais - nunca
	sai da maquina para a internet, entao nao pode falhar por bloqueio de
	IP, instabilidade de um site de terceiros, ou exigir que exista
	conexao com a internet (funciona ate numa rede isolada).

	Junta tres sinais, cada um obtido de uma forma diferente:
	  1) Se ha algum processo REALMENTE escutando na porta agora
	     (reaproveita a mesma logica de list_listening_ports).
	  2) Se existe uma regra de firewall de ENTRADA ativa que permite
	     aquela porta/protocolo (find_matching_active_rule).
	  3) Para TCP, uma tentativa real de conexao NO ENDERECO em que a porta
	     escuta (127.0.0.1 quando escuta em 0.0.0.0; ::1 quando escuta em
	     "::"; o proprio IP quando o servico escuta so em um IP da rede) - o
	     jeito mais direto de confirmar que algo aceita conexao ali agora.
	     Isto NAO confirma alcance vindo de fora da rede (isso dependeria
	     do NAT do roteador e do provedor, fora do alcance de qualquer
	     teste puramente local) - por isso o resultado e chamado de
	     "conexao local", nunca de "acessivel de fora". Para UDP nao ha
	     "conexao" (protocolo sem estado), entao este item fica None.

	Devolve um dicionario com:
	  "escutando": True/False
	  "processo": nome do processo responsavel (ou None)
	  "pid": PID do processo (ou None)
	  "regra_permite": True/False - existe regra de entrada ativa feita
	             ESPECIFICAMENTE para esta porta/protocolo. Uma regra
	             generica de programa (LocalPort "Any") NAO conta: ela
	             libera qualquer porta para aquele programa e nao diz
	             nada sobre esta porta - antes ela era mostrada como se
	             fosse a regra da porta (ex.: "Microsoft Teams" aparecendo
	             para a porta 2222 de uma VM).
	  "regra_nome": nome da regra especifica encontrada (ou None). Nunca
	             o nome de uma regra generica.
	  "regra_especifica": True quando ha regra especifica; None caso
	             contrario (mantido por compatibilidade).
	  "so_regra_generica": True se NAO ha regra especifica mas existe
	             pelo menos uma regra generica de programa ativa que
	             cobre a porta (o nome dela de proposito nao e devolvido).
	  "conexao_local_ok": True/False para TCP; None para UDP (nao testavel)
	  "enderecos_escuta": enderecos em que a porta escuta agora (vazio se
	             nada escuta)
	  "endereco_testado": endereco em que a conexao foi tentada (o que
	             respondeu; se nenhum, todos os tentados); None para UDP
	  "processos": lista com UM item por processo que escuta na porta:
	             {"processo", "pid", "enderecos", "conexao_local_ok",
	             "endereco_testado"} - cada um com os seus proprios enderecos
	             e o seu proprio teste de conexao. "processo"/"pid" acima sao
	             os do primeiro; "conexao_local_ok" acima e True se algum
	             aceitou.
	  "porta_comumente_bloqueada_pelo_provedor": True se a porta esta
	             entre as que provedores costumam bloquear por padrao -
	             vale avisar o usuario disso, ja que mesmo um resultado
	             local 100% positivo nao garante alcance de fora da rede.
	"""
	protocolo = (protocolo or "").strip().upper()
	porta_int = int(porta)

	# Um item por PROCESSO que escuta na porta, cada um com os SEUS
	# enderecos: dois processos podem dividir a mesma porta em IPs
	# diferentes, e juntar tudo atribuiria os enderecos de um ao outro.
	processos = []
	for item in list_listening_ports():
		if item["porta"] == porta_int and item["protocolo"] == protocolo:
			existente = next((x for x in processos if x["pid"] == item["pid"]), None)
			if existente is None:
				existente = {"processo": item["processo"], "pid": item["pid"], "enderecos": []}
				processos.append(existente)
			for a in item.get("enderecos") or []:
				if a not in existente["enderecos"]:
					existente["enderecos"].append(a)
	escutando = bool(processos)
	processo = processos[0]["processo"] if processos else None
	pid = processos[0]["pid"] if processos else None
	enderecos = []
	for pr in processos:
		for a in pr["enderecos"]:
			if a not in enderecos:
				enderecos.append(a)

	analise = analyze_port_rules(protocolo, porta_int, "in")
	permitida = analise["estado"] == "allowed"
	regra_especifica = permitida and analise["especifica"]

	conexao_local_ok = None
	endereco_testado = None
	if protocolo == "TCP":
		# Sem nenhum processo escutando, ainda tenta o loopback (a porta
		# pode estar sendo atendida por algo que o netstat nao mostrou).
		for pr in (processos or [{"processo": None, "pid": None, "enderecos": []}]):
			alvos = _alvos_de_conexao(pr["enderecos"])
			pr["conexao_local_ok"] = False
			pr["endereco_testado"] = None
			for alvo in alvos:
				try:
					with socket.create_connection((alvo, porta_int), timeout=timeout):
						pr["conexao_local_ok"] = True
						pr["endereco_testado"] = alvo
						break
				except Exception:
					continue
			if pr["endereco_testado"] is None:
				pr["endereco_testado"] = ", ".join(alvos)
			if not processos:
				semproc = pr
		if processos:
			ok = next((x for x in processos if x["conexao_local_ok"]), None)
			conexao_local_ok = ok is not None
			endereco_testado = (ok or processos[0])["endereco_testado"]
		else:
			conexao_local_ok = semproc["conexao_local_ok"]
			endereco_testado = semproc["endereco_testado"]
	else:
		for pr in processos:
			pr["conexao_local_ok"] = None
			pr["endereco_testado"] = None

	return {
		"escutando": escutando,
		"processo": processo,
		"pid": pid,
		"regra_permite": bool(regra_especifica),
		"regra_nome": analise["regra"] if regra_especifica else None,
		"regra_especifica": True if regra_especifica else None,
		"so_regra_generica": bool(permitida and not analise["especifica"]),
		"regra_estado": analise["estado"],
		"regra_bloqueio": analise["regra"] if analise["estado"] == "blocked" else None,
		"regra_parcial": analise["regra"] if analise["estado"] == "partial" else None,
		"regra_restricoes": analise["restricoes"],
		"firewall_desligado": analise["estado"] == "off",
		"conexao_local_ok": conexao_local_ok,
		"enderecos_escuta": enderecos,
		"endereco_testado": endereco_testado,
		"processos": processos,
		"porta_comumente_bloqueada_pelo_provedor": porta_int in PORTAS_COMUMENTE_BLOQUEADAS_PELO_PROVEDOR,
	}
