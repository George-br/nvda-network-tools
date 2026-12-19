# -*- coding: utf-8 -*-
# Testes das correcoes da revisao de dezembro de 2026. Cada classe cobre uma
# correcao e foi escrita para FALHAR no codigo anterior. Fora da NVDA, so
# Python padrao.

import ast
import os
import struct
import sys
import unittest
import warnings
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
	sys.path.insert(0, ROOT)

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


if __name__ == "__main__":
	unittest.main()
