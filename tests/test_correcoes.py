# -*- coding: utf-8 -*-
# Testes das correcoes da revisao de dezembro de 2026. Cada classe cobre uma
# correcao e foi escrita para FALHAR no codigo anterior. Fora da NVDA, so
# Python padrao.

import ast
import contextlib
import os
import time
import struct
import sys
import unittest
import warnings
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
	sys.path.insert(0, ROOT)
_AQUI = os.path.dirname(os.path.abspath(__file__))
if _AQUI not in sys.path:
	sys.path.insert(0, _AQUI)

from networkToolsLib import netinfo as net  # noqa: E402
from networkToolsLib import firewall as fw  # noqa: E402
from networkToolsLib import sysutils as su  # noqa: E402


class PingSubMillisecondTests(unittest.TestCase):
	"""Item 1: respostas abaixo de 1 ms ("tiempo<1m", "time<1ms") eram perda."""

	def _parse(self, texto, count=4):
		with mock.patch.object(net, "run", return_value=(True, texto)):
			return net.ping_parse("127.0.0.1", count=count)

	def test_spanish_no_s(self):
		saida = "\n".join(
			"Respuesta desde 127.0.0.1: bytes=32 tiempo<1m TTL=128" for _i in range(4)) + (
			"\nEstadisticas de ping para 127.0.0.1:\n"
			"    Paquetes: enviados = 4, recibidos = 4, perdidos = 0\n"
			"    (0% perdidos),\n")
		r = self._parse(saida)
		self.assertEqual(r["recv"], 4)
		self.assertEqual(r["loss"], 0)
		self.assertEqual(r["avg"], 0)

	def test_english_and_mixed(self):
		saida = ("Reply from 192.168.1.1: bytes=32 time<1ms TTL=64\n"
			"Reply from 192.168.1.1: bytes=32 time=3ms TTL=64\n"
			"Request timed out.\n"
			"Reply from 192.168.1.1: bytes=32 time<1ms TTL=64\n")
		r = self._parse(saida)
		self.assertEqual((r["recv"], r["loss"]), (3, 25))

	def test_other_languages(self):
		for linha in ("Antwort von 1.1.1.1: Bytes=32 Zeit<1ms TTL=64",
				"Réponse de 1.1.1.1 : octets=32 temps<1ms TTL=64",
				"Risposta da 1.1.1.1: byte=32 durata<1ms TTL=64",
				"Ответ от 1.1.1.1: число байт=32 время<1мс TTL=64"):
			self.assertEqual(net.ping_reply_times(linha), [0], linha)

	def test_unreachable_reply_is_not_a_reply(self):
		saida = ("Reply from 192.168.1.1: Destination host unreachable.\n"
			"Reply from 192.168.1.1: Destination host unreachable.\n")
		r = self._parse(saida, count=2)
		self.assertEqual(r["recv"], 0)
		self.assertEqual(r["loss"], 100)

	def test_normal_times_still_parsed(self):
		self.assertEqual(net.ping_reply_times("Reply from 8.8.8.8: bytes=32 time=12ms TTL=117"), [12])
		self.assertEqual(net.ping_reply_times("Respuesta desde 8.8.8.8: bytes=32 tiempo=1ms TTL=117"), [1])


class PythonCompatTests(unittest.TestCase):
	"""Item 9: contagem posicional em re.split/sub/subn e obsoleta no Python
	3.13 e sai nas versoes novas (o NVDA 2027.1 usa Python 3.15)."""

	def test_no_positional_count_in_re_calls(self):
		ruins = []
		pastas = [os.path.join(ROOT, "globalPlugins"), os.path.join(ROOT, "networkToolsLib")]
		for pasta in pastas:
			for nome in sorted(os.listdir(pasta)):
				if not nome.endswith(".py"):
					continue
				with open(os.path.join(pasta, nome), encoding="utf-8") as f:
					arvore = ast.parse(f.read())
				for n in ast.walk(arvore):
					if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
							and isinstance(n.func.value, ast.Name) and n.func.value.id == "re"):
						continue
					limite = {"split": 3, "sub": 4, "subn": 4}.get(n.func.attr)
					if limite and len(n.args) >= limite:
						ruins.append("%s:%d re.%s" % (nome, n.lineno, n.func.attr))
		self.assertEqual(ruins, [])

	def test_host_from_text_has_no_deprecation_warning(self):
		with warnings.catch_warnings():
			warnings.simplefilter("error", DeprecationWarning)
			self.assertEqual(net.host_from_text("https://www.gov.br/pt-br?x=1#a"), "www.gov.br")
			self.assertEqual(net.host_from_text("exemplo.com/caminho"), "exemplo.com")


def _resposta_dns(qid, rcode=0, an=1, qr=True, curta=False):
	if curta:
		return b"\x00" * 5
	flags = (0x8000 if qr else 0) | 0x0100 | rcode
	return struct.pack(">HHHHHH", qid, flags, 1, an, 0, 0) + b"\x00" * 4


class _FakeHttpResp:
	def __init__(self, corpo, status=200):
		self._c, self.status = corpo, status

	def read(self):
		return self._c

	def __enter__(self):
		return self

	def __exit__(self, *a):
		return False


class DohValidationTests(unittest.TestCase):
	"""Item 6: DoH aceitava qualquer corpo >= 12 bytes (REFUSED = "funciona")."""

	def _doh(self, **kw):
		def fake(req, timeout=None):
			import base64
			b64 = req.full_url.split("dns=")[1]
			qid = struct.unpack(">H", base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))[:2])[0]
			return _FakeHttpResp(_resposta_dns(qid, **kw))
		with mock.patch.object(net.urllib.request, "urlopen", fake):
			return net.test_doh("1.1.1.1")

	def test_valid(self):
		self.assertTrue(self._doh())

	def test_refused_servfail_nxdomain_are_failures(self):
		for rc in (5, 2, 3):
			self.assertFalse(self._doh(rcode=rc), rc)

	def test_no_answers(self):
		self.assertFalse(self._doh(an=0))

	def test_not_a_response(self):
		self.assertFalse(self._doh(qr=False))

	def test_truncated(self):
		self.assertFalse(self._doh(curta=True))

	def test_wrong_id(self):
		self.assertEqual(net.validate_dns_response(_resposta_dns(1), qid=2)[0], "invalid")

	def test_validator_matches_udp_semantics(self):
		self.assertEqual(net.validate_dns_response(_resposta_dns(7, rcode=5), 7), ("rcode", 5, 1))
		self.assertEqual(net.validate_dns_response(_resposta_dns(7), 7)[0], "ok")


class BestDnsLossTests(unittest.TestCase):
	"""Item 5: o ranking do melhor DNS ignorava a perda de consultas."""

	def test_loss_beats_latency(self):
		def lat(ip, domain, timeout):
			return 10 if ip == "1.1.1.1" else 12

		def multi(ip, domain, samples, timeout):
			if ip == "1.1.1.1":
				return {"avg": 10, "jitter": 1, "std": 1, "loss": 60}
			return {"avg": 12, "jitter": 1, "std": 1, "loss": 0}
		with mock.patch.object(net, "measure_dns_latency", lat), \
				mock.patch.object(net, "measure_dns_latency_multi", multi), \
				mock.patch.object(net, "identify_dns_provider", lambda ip: None):
			r = net.find_best_dns(candidates=["1.1.1.1", "8.8.8.8"], samples=5, finalists=2)
		self.assertEqual([x["ip"] for x in r], ["8.8.8.8", "1.1.1.1"])

	def test_equal_loss_sorts_by_latency(self):
		def multi(ip, domain, samples, timeout):
			return {"avg": 5 if ip == "9.9.9.9" else 9, "jitter": 0, "std": 0, "loss": 0}
		with mock.patch.object(net, "measure_dns_latency", lambda ip, d, t: 7), \
				mock.patch.object(net, "measure_dns_latency_multi", multi), \
				mock.patch.object(net, "identify_dns_provider", lambda ip: None):
			r = net.find_best_dns(candidates=["8.8.8.8", "9.9.9.9"], samples=3, finalists=2)
		self.assertEqual(r[0]["ip"], "9.9.9.9")


import contextlib

NETSH_STATE_ES = (
	"Configuración del perfil de dominio:\n" + "-" * 70 + "\nEstado                                ACTIVAR\n\n"
	"Configuración del perfil privado:\n" + "-" * 70 + "\nEstado                                ACTIVAR\n\n"
	"Configuración del perfil público:\n" + "-" * 70 + "\nEstado                                DESACTIVAR\n")


class FakePolicy:
	"""Politica COM falsa: FirewallEnabled(perfil) e CurrentProfileTypes."""

	def __init__(self, estados, atual=2, regras=()):
		self._e, self.CurrentProfileTypes, self.Rules = estados, atual, list(regras)

	def FirewallEnabled(self, perfil):
		return self._e[perfil]


def com_falso(pol):
	@contextlib.contextmanager
	def _p():
		yield pol
	return _p


class FirewallProfilesTests(unittest.TestCase):
	"""Item 2: palavra desconhecida virava "Desligado"."""

	def test_unknown_word_is_unknown_not_off(self):
		with mock.patch.object(fw, "run", return_value=(True, NETSH_STATE_ES)), \
				mock.patch.object(fw, "_policy", com_falso(None)):
			r = fw.firewall_profiles_state()
		self.assertEqual(len(r), 3)
		self.assertEqual([p["ligado"] for p in r], [None, None, None])

	def test_com_overrides_text(self):
		pol = FakePolicy({1: True, 2: True, 4: False}, atual=2)
		with mock.patch.object(fw, "run", return_value=(True, NETSH_STATE_ES)), \
				mock.patch.object(fw, "_policy", com_falso(pol)):
			r = fw.firewall_profiles_state()
		self.assertEqual([p["ligado"] for p in r], [True, True, False])
		self.assertEqual([p["ativo"] for p in r], [False, True, False])
		self.assertEqual([p["id"] for p in r], ["domain", "private", "public"])
		self.assertIn("dominio", r[0]["perfil"])

	def test_com_alone_when_netsh_fails(self):
		pol = FakePolicy({1: False, 2: False, 4: False})
		with mock.patch.object(fw, "run", return_value=(False, "")), \
				mock.patch.object(fw, "_policy", com_falso(pol)):
			r = fw.firewall_profiles_state()
		self.assertEqual([p["ligado"] for p in r], [False, False, False])
		self.assertEqual(r[0]["perfil"], "")

	def test_com_indexing_syntax_also_works(self):
		class Idx:
			CurrentProfileTypes = 1
			Rules = []

			class FirewallEnabled:
				def __getitem__(self, k):
					return k == 1
			FirewallEnabled = FirewallEnabled()
		with mock.patch.object(fw, "run", return_value=(False, "")), \
				mock.patch.object(fw, "_policy", com_falso(Idx())):
			r = fw.firewall_profiles_state()
		self.assertEqual([p["ligado"] for p in r], [True, False, False])

	def test_known_words_still_work_without_com(self):
		en = ("Domain Profile Settings:\n" + "-" * 70 + "\nState                                 ON\n\n"
			"Private Profile Settings:\n" + "-" * 70 + "\nState                                 OFF\n")
		with mock.patch.object(fw, "run", return_value=(True, en)), \
				mock.patch.object(fw, "_policy", com_falso(None)):
			r = fw.firewall_profiles_state()
		self.assertEqual([p["ligado"] for p in r], [True, False])

	def test_rule_enabled_unknown_word_uses_com(self):
		class R:
			def __init__(s, nome, hab):
				s.Name, s.Enabled, s.Direction = nome, hab, 1
		bloco = ("Nome da regra: Servidor X\n" + "-" * 30 + "\nHabilitada: ??\nDirection: In\nProfiles: Any\n"
			"Grouping:\nLocalIP: Any\nRemoteIP: Any\nProtocol: TCP\nLocalPort: 80\nRemotePort: Any\nEdge traversal: No\nAction: Allow\n")
		pol = FakePolicy({}, regras=[R("Servidor X", True)])
		with mock.patch.object(fw, "run", return_value=(True, bloco)), \
				mock.patch.object(fw, "_policy", com_falso(pol)):
			r = fw.list_firewall_rules("in")
		self.assertIs(r[0]["ativa"], True)
		with mock.patch.object(fw, "run", return_value=(True, bloco)), \
				mock.patch.object(fw, "_policy", com_falso(None)):
			r = fw.list_firewall_rules("in")
		self.assertIsNone(r[0]["ativa"])


class FakeRule:
	def __init__(self, nome, acao=1, proto=6, portas="80", hab=True, perfis=0x7FFFFFFF,
			remoto="*", app="", servico="", direcao=1):
		self.Name, self.Action, self.Protocol, self.LocalPorts = nome, acao, proto, portas
		self.Enabled, self.Profiles, self.RemoteAddresses = hab, perfis, remoto
		self.ApplicationName, self.ServiceName, self.Direction = app, servico, direcao


class PortRulesAnalysisTests(unittest.TestCase):
	"""Item 3: so as regras de permissao eram lidas; bloqueio, perfil, IP
	remoto, programa e firewall desligado eram ignorados."""

	def _a(self, regras, estados=None, atual=2, proto="TCP", porta=80):
		pol = FakePolicy(estados or {1: True, 2: True, 4: True}, atual=atual, regras=regras)
		with mock.patch.object(fw, "_policy", com_falso(pol)):
			return fw.analyze_port_rules(proto, porta, "in")

	def test_plain_allow(self):
		r = self._a([FakeRule("Web")])
		self.assertEqual((r["estado"], r["regra"], r["especifica"]), ("allowed", "Web", True))
		self.assertEqual(r["fonte"], "com")

	def test_block_wins_over_allow(self):
		r = self._a([FakeRule("Web"), FakeRule("Bloqueia 80", acao=0)])
		self.assertEqual((r["estado"], r["regra"]), ("blocked", "Bloqueia 80"))

	def test_disabled_block_is_ignored(self):
		r = self._a([FakeRule("Web"), FakeRule("Bloqueia 80", acao=0, hab=False)])
		self.assertEqual(r["estado"], "allowed")

	def test_rule_for_other_profile_does_not_count(self):
		r = self._a([FakeRule("So publico", perfis=4)], atual=2)
		self.assertEqual(r["estado"], "none")
		self.assertEqual(r["restricoes"], ["other_profile"])

	def test_remote_ip_restricted_is_partial(self):
		r = self._a([FakeRule("So um IP", remoto="192.168.1.10")])
		self.assertEqual(r["estado"], "partial")
		self.assertIn("remote", r["restricoes"])

	def test_program_restricted_is_partial(self):
		r = self._a([FakeRule("Programa", app="C:\\x\\a.exe")])
		self.assertEqual(r["estado"], "partial")
		self.assertIn("program", r["restricoes"])

	def test_service_restricted_is_partial(self):
		self.assertEqual(self._a([FakeRule("Servico", servico="Spooler")])["estado"], "partial")

	def test_restricted_block_with_open_allow_is_partial(self):
		r = self._a([FakeRule("Web"), FakeRule("Bloq prog", acao=0, app="C:\\x\\a.exe")])
		self.assertEqual(r["estado"], "partial")
		self.assertIn("block_partial", r["restricoes"])

	def test_firewall_off_in_active_profile(self):
		r = self._a([FakeRule("Web")], estados={1: True, 2: False, 4: True}, atual=2)
		self.assertEqual(r["estado"], "off")

	def test_firewall_off_in_inactive_profile_only_is_irrelevant(self):
		r = self._a([FakeRule("Web")], estados={1: True, 2: True, 4: False}, atual=2)
		self.assertEqual(r["estado"], "allowed")

	def test_other_protocol_and_port_do_not_match(self):
		self.assertEqual(self._a([FakeRule("UDP", proto=17)])["estado"], "none")
		self.assertEqual(self._a([FakeRule("Outra", portas="81")])["estado"], "none")
		self.assertEqual(self._a([FakeRule("Qualquer", proto=256, portas=None)])["estado"], "allowed")

	def test_generic_rule_not_specific(self):
		r = self._a([FakeRule("Generica", portas=None)])
		self.assertEqual((r["estado"], r["especifica"]), ("allowed", False))

	def test_test_port_local_reports_block(self):
		pol = FakePolicy({1: True, 2: True, 4: True}, atual=2, regras=[FakeRule("Web"), FakeRule("Bloqueio", acao=0)])
		with mock.patch.object(fw, "_policy", com_falso(pol)), \
				mock.patch.object(fw, "list_listening_ports", return_value=[]), \
				mock.patch.object(fw.socket, "create_connection", side_effect=OSError):
			r = fw.test_port_local("TCP", 80, timeout=0.1)
		self.assertEqual(r["regra_bloqueio"], "Bloqueio")
		self.assertFalse(r["regra_permite"])

	def test_netsh_fallback_sees_block_rule(self):
		bloco = ("Rule Name: Bloqueio\n" + "-" * 30 + "\nEnabled: Yes\nDirection: In\nProfiles: Domain,Private,Public\n"
			"Grouping:\nLocalIP: Any\nRemoteIP: Any\nProtocol: TCP\nLocalPort: 80\nRemotePort: Any\nEdge traversal: No\nAction: Block\n")
		with mock.patch.object(fw, "run", return_value=(True, bloco)), \
				mock.patch.object(fw, "_policy", com_falso(None)):
			r = fw.analyze_port_rules("TCP", 80, "in")
		self.assertEqual((r["estado"], r["fonte"]), ("blocked", "netsh"))


NETSH_CONFIG_RU = (
	"Конфигурация интерфейса \"Ethernet\"\n"
	"    DHCP включен:                         Да\n"
	"    IP-адрес:                           192.168.1.20\n"
	"    Маска подсети:                      192.168.1.0/24 (маска 255.255.255.0)\n"
	"    Основной шлюз:                      192.168.1.1\n")
NETSH_CONFIG_UNKNOWN = (
	"Configuration for interface \"Ethernet\"\n"
	"    DHCP enabled:                         Sí-ish\n"
	"    IP Address:                           192.168.1.20\n"
	"    Subnet Prefix:                        192.168.1.0/24 (mask 255.255.255.0)\n"
	"    Default Gateway:                      192.168.1.1\n")


class DhcpDetectionTests(unittest.TestCase):
	"""DHCP em idioma desconhecido virava "IP estatico"."""

	def _cfg(self, texto, nativo):
		with mock.patch.object(net, "native_dhcp", return_value=nativo), \
				mock.patch.object(net, "_all_macs", return_value={}):
			nv, _v = net._parse_ip_show_config_blocks(texto)
		return nv[0]["dhcp"] if nv else "sem bloco"

	def test_native_wins_over_unknown_text(self):
		self.assertIs(self._cfg(NETSH_CONFIG_UNKNOWN, True), True)
		self.assertIs(self._cfg(NETSH_CONFIG_UNKNOWN, False), False)

	def test_unknown_text_without_native_is_unknown_not_static(self):
		self.assertIsNone(self._cfg(NETSH_CONFIG_UNKNOWN, None))

	def test_known_words_without_native(self):
		self.assertIs(self._cfg(NETSH_CONFIG_UNKNOWN.replace("Sí-ish", "Yes"), None), True)
		self.assertIs(self._cfg(NETSH_CONFIG_UNKNOWN.replace("Sí-ish", "No"), None), False)

	def test_native_flag_read_from_adapter_flags(self):
		ad = [{"name": "Ethernet", "dhcp": True}, {"name": "Wi-Fi", "dhcp": False}]
		with mock.patch.object(su, "native_adapters", return_value=ad):
			self.assertIs(su.native_dhcp("ethernet"), True)
			self.assertIs(su.native_dhcp("Wi-Fi"), False)
			self.assertIsNone(su.native_dhcp("Outro"))


class SpeedtestTimingTests(unittest.TestCase):
	"""Item 8: o cronometro comecava antes da conexao (DNS+TCP+TLS entrava
	na velocidade e na latencia)."""
	ATRASO = 0.3

	def _patch(self, base, atrasos=None):
		real = net._cf_connect
		contador = {"n": 0}

		def conecta(url, timeout):
			i = contador["n"]
			contador["n"] += 1
			time.sleep((atrasos or [self.ATRASO])[i % len(atrasos or [self.ATRASO])])
			return real(url, timeout)
		return [mock.patch.object(net, "_CF_DOWN_URL", base + "/__down?bytes={n}"),
			mock.patch.object(net, "_CF_UP_URL", base + "/__up"),
			mock.patch.object(net, "_cf_connect", conecta)]

	def _com(self, patches):
		stack = contextlib.ExitStack()
		for p in patches:
			stack.enter_context(p)
		return stack

	def test_download_excludes_connect_time(self):
		from tests_speed_server import servidor_local
		n = 2_000_000
		with servidor_local() as (base, _s), self._com(self._patch(base)):
			mbps, err = net._speedtest_download_mbps(num_bytes=n, connections=1)
		self.assertIsNone(err)
		# Contando o atraso de 0,3 s o maximo seria n*8/0,3 = ~53 Mbps.
		self.assertGreater(mbps, n * 8 / self.ATRASO / 1e6 * 2)

	def test_upload_excludes_connect_time(self):
		from tests_speed_server import servidor_local
		n = 2_000_000
		with servidor_local() as (base, _s), self._com(self._patch(base)):
			mbps, err = net._speedtest_upload_mbps(num_bytes=n, connections=1)
		self.assertIsNone(err)
		self.assertGreater(mbps, n * 8 / self.ATRASO / 1e6 * 2)

	def test_parallel_uses_common_start(self):
		from tests_speed_server import servidor_local
		n = 1_000_000
		with servidor_local() as (base, _s), self._com(self._patch(base, atrasos=[0.05, 0.4, 0.2, 0.3])):
			t0 = time.perf_counter()
			mbps, err = net._speedtest_download_mbps(num_bytes=n, connections=4)
			total = time.perf_counter() - t0
		self.assertIsNone(err)
		self.assertGreater(total, 0.4)
		# 4 MB no total: se o atraso entrasse, ficaria abaixo de 4e6*8/0,4/1e6 = 80 Mbps.
		self.assertGreater(mbps, 160)

	def test_latency_excludes_connect_and_reuses_connection(self):
		from tests_speed_server import servidor_local
		with servidor_local() as (base, stats), self._com(self._patch(base)):
			ms = net._speedtest_latency_ms(samples=3)
		self.assertIsNotNone(ms)
		self.assertLess(ms, 100)  # antes: ~300 ms por amostra
		self.assertEqual(stats["conexoes_pedidos"], 4)  # aquecimento + 3 amostras

	def test_connect_failure_reports_error(self):
		def falha(url, timeout):
			raise OSError("sem rede")
		with mock.patch.object(net, "_cf_connect", falha):
			self.assertEqual(net._speedtest_download_mbps(num_bytes=10, connections=2)[0], None)
			mbps, err = net._speedtest_upload_mbps(num_bytes=10, connections=1)
		self.assertIsNone(mbps)
		self.assertIn("sem rede", err)

	def test_loss_test_runs_before_download_with_native_icmp(self):
		ordem = []
		with mock.patch.object(net, "icmp_available", return_value=True), \
				mock.patch.object(net, "_speedtest_latency_ms", lambda **k: ordem.append("lat") or 5), \
				mock.patch.object(net, "speedtest_meta", lambda: ordem.append("meta") or {"error": None}), \
				mock.patch.object(net, "_packet_loss_test", lambda *a, **k: ordem.append("loss") or {"loss": 0}), \
				mock.patch.object(net, "_speedtest_download_mbps", lambda **k: ordem.append("down") or (1.0, None)), \
				mock.patch.object(net, "_speedtest_upload_mbps", lambda **k: ordem.append("up") or (1.0, None)):
			r = net.internet_speed_test()
		self.assertLess(ordem.index("loss"), ordem.index("down"))
		self.assertLess(ordem.index("meta"), ordem.index("down"))
		self.assertEqual(r["packet_loss_pct"], 0)


class TracertTests(unittest.TestCase):
	"""Parte 2: tracert em russo/chines, "<1 ms" e "destino alcancado"."""

	def test_latin_cyrillic_and_chinese_units(self):
		h = net.tracert_hop("  1     1 ms     2 ms     3 ms  192.168.1.1")
		self.assertEqual((h["n"], h["ip"], h["ms"]), ("1", "192.168.1.1", 2))
		h = net.tracert_hop("  2     5 мс     7 мс     9 мс  10.0.0.1")
		self.assertEqual((h["ip"], h["ms"]), ("10.0.0.1", 7))
		h = net.tracert_hop("  3    <1 毫秒   <1 毫秒   <1 毫秒 172.16.0.1")
		self.assertEqual((h["ip"], h["ms"], h["menos_de_1"]), ("172.16.0.1", 0, True))

	def test_less_than_one_keeps_marker(self):
		h = net.tracert_hop("  1    <1 ms    <1 ms     1 ms  192.168.0.1")
		self.assertEqual(h["ms"], 0)
		self.assertFalse(h["menos_de_1"])
		h = net.tracert_hop("  1    <1 ms    <1 ms    <1 ms  192.168.0.1")
		self.assertTrue(h["menos_de_1"])

	def test_timeout_hop_has_no_ip(self):
		h = net.tracert_hop("  4     *        *        *     Request timed out.")
		self.assertEqual((h["ip"], h["ms"]), (None, None))
		h = net.tracert_hop("  4     *        *        *     Tiempo de espera agotado para esta solicitud.")
		self.assertIsNone(h["ip"])

	def test_non_hop_lines(self):
		self.assertIsNone(net.tracert_hop("Tracing route to example.com [93.184.216.34]"))
		self.assertIsNone(net.tracert_hop("  4  192.168.1.1  reports: Destination net unreachable."))
		self.assertIsNone(net.tracert_hop(""))

	def test_target_from_header_any_language(self):
		self.assertEqual(net.tracert_target_ip("Tracing route to example.com [93.184.216.34]"), "93.184.216.34")
		self.assertEqual(net.tracert_target_ip("Traza a la dirección example.com [2606:2800:220:1::1]"), "2606:2800:220:1::1")
		self.assertEqual(net.tracert_target_ip("Трассировка маршрута к example.com [93.184.216.34]"), "93.184.216.34")
		self.assertIsNone(net.tracert_target_ip("over a maximum of 30 hops:"))

	def test_reached_only_when_last_hop_is_target(self):
		ok = [{"ip": "10.0.0.1"}, {"ip": "93.184.216.34"}]
		self.assertTrue(net.tracert_reached(ok, "93.184.216.34"))
		# Terminou cedo por "Destination net unreachable" de um roteador:
		self.assertFalse(net.tracert_reached([{"ip": "10.0.0.1"}, {"ip": "192.168.1.1"}], "93.184.216.34"))
		self.assertFalse(net.tracert_reached([{"ip": "10.0.0.1"}, {"ip": None}], "93.184.216.34"))
		self.assertIsNone(net.tracert_reached(ok, None))
		# Mesmo IPv6 escrito de outro jeito:
		self.assertTrue(net.tracert_reached([{"ip": "2606:2800:220:1:0:0:0:1"}], "2606:2800:220:1::1"))


if __name__ == "__main__":
	unittest.main()
