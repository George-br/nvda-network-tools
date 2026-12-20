# -*- coding: utf-8 -*-
# Testes do teste de velocidade na rede local (networkToolsLib/lanspeed.py),
# incluindo os de SEGURANCA do servidor: codigo errado, travamento, mensagens
# malformadas, IP fora da rede local, limite de conexoes e de duracao.

import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
	sys.path.insert(0, ROOT)

from networkToolsLib import lanspeed as L  # noqa: E402


def servidor(**kw):
	kw.setdefault("host", "127.0.0.1")
	kw.setdefault("port", 0)
	s = L.LanSpeedServer(**kw)
	s.start()
	return s


def _msg(sock, obj):
	d = json.dumps(obj).encode()
	sock.sendall(struct.pack(">H", len(d)) + d)


def _ler_msg(sock):
	(n,) = struct.unpack(">H", sock.recv(2))
	return json.loads(sock.recv(n))


class TokenTests(unittest.TestCase):
	def test_make_and_normalize(self):
		t = L.make_token()
		self.assertRegex(t, r"^\d{8}$")
		self.assertEqual(L.normalize_token("1234 5678"), "12345678")
		self.assertEqual(L.normalize_token("1234-5678"), "12345678")
		self.assertEqual(L.format_token("12345678"), "1234 5678")

	def test_rejects_bad_codes(self):
		for ruim in ("", None, "1234567", "123456789", "abcd efgh", "1234 567x", "١٢٣٤٥٦٧٨", "1234\n5678;"):
			self.assertIsNone(L.normalize_token(ruim), repr(ruim))

	def test_tokens_vary(self):
		self.assertGreater(len({L.make_token() for _i in range(50)}), 40)


class PeerTests(unittest.TestCase):
	def test_only_local_addresses(self):
		for ok in ("192.168.1.5", "10.0.0.1", "172.16.5.5", "169.254.1.1", "127.0.0.1", "100.64.0.9",
				"::1", "fe80::1%12", "::ffff:192.168.1.7", "fd00::5"):
			self.assertTrue(L.peer_allowed(ok), ok)
		for ruim in ("8.8.8.8", "1.1.1.1", "93.184.216.34", "::ffff:8.8.8.8", "2001:4860:4860::8888",
				"garbage", "", "300.1.1.1"):
			self.assertFalse(L.peer_allowed(ruim), ruim)

	def test_allow_ip_is_exclusive(self):
		self.assertTrue(L.peer_allowed("192.168.1.5", "192.168.1.5"))
		self.assertFalse(L.peer_allowed("192.168.1.6", "192.168.1.5"))
		self.assertFalse(L.peer_allowed("192.168.1.5", "nao-e-ip"))


class RoundTripTests(unittest.TestCase):
	def test_full_run_on_loopback(self):
		srv = servidor()
		try:
			etapas = []
			r = L.run_test("127.0.0.1", srv.port, srv.token, secs=1, streams=2, on_stage=etapas.append)
		finally:
			srv.stop()
		self.assertEqual(etapas, ["latency", "download", "upload"])
		self.assertIsNone(r["error"])
		self.assertEqual(r["latency"]["loss"], 0)
		self.assertEqual(r["latency"]["recv"], 20)
		self.assertGreater(r["download_mbps"], 10)
		self.assertGreater(r["upload_mbps"], 10)
		self.assertEqual(srv.stop_reason, "stopped")

	def test_code_with_spaces_is_accepted(self):
		srv = servidor()
		try:
			lat = L.measure_latency("127.0.0.1", srv.port, srv.token, count=3)
			r = L.run_test("127.0.0.1", srv.port, L.format_token(srv.token), secs=1)
		finally:
			srv.stop()
		self.assertEqual(lat["recv"], 3)
		self.assertIsNone(r["error"])

	def test_progress_ticks_in_milliseconds(self):
		class P:
			total = 0
			def tick(self, n=1):
				self.total += n
		srv = servidor()
		p = P()
		try:
			L.run_test("127.0.0.1", srv.port, srv.token, secs=1, progress=p)
		finally:
			srv.stop()
		self.assertGreater(p.total, 1500)  # 1000 da latencia + ~2 x 1 s

	def test_duration_is_capped_by_server(self):
		srv = servidor(max_secs=1)
		try:
			t0 = time.perf_counter()
			mbps, err = L.measure_download("127.0.0.1", srv.port, srv.token, secs=10)
			dt = time.perf_counter() - t0
		finally:
			srv.stop()
		self.assertIsNone(err)
		self.assertLess(dt, 4)

	def test_cancel_stops_download(self):
		srv = servidor()
		ev = threading.Event()
		threading.Timer(0.4, ev.set).start()
		try:
			t0 = time.perf_counter()
			mbps, err = L.measure_download("127.0.0.1", srv.port, srv.token, secs=20, cancel=ev)
			dt = time.perf_counter() - t0
		finally:
			srv.stop()
		self.assertEqual(err.kind, "cancelled")
		self.assertLess(dt, 3)

	def test_nothing_listening(self):
		s = socket.socket()
		s.bind(("127.0.0.1", 0))
		porta = s.getsockname()[1]
		s.close()
		r = L.run_test("127.0.0.1", porta, "12345678", secs=1)
		self.assertEqual(r["error"].kind, "refused")


class SecurityTests(unittest.TestCase):
	def test_wrong_code_is_refused(self):
		srv = servidor(token="11112222")
		eventos = []
		srv._on_event = lambda t, d: eventos.append(t)
		try:
			with self.assertRaises(L.LanSpeedError) as cm:
				L.measure_latency("127.0.0.1", srv.port, "99998888", count=2)
			self.assertEqual(cm.exception.kind, "auth")
			self.assertIn("auth_fail", eventos)
			# O codigo certo continua funcionando depois de uma tentativa errada.
			self.assertEqual(L.measure_latency("127.0.0.1", srv.port, "11112222", count=2)["recv"], 2)
		finally:
			srv.stop()

	def test_locks_after_too_many_wrong_codes(self):
		srv = servidor(token="11112222")
		try:
			for _i in range(L.MAX_AUTH_FAILURES):
				with self.assertRaises(L.LanSpeedError):
					L.measure_latency("127.0.0.1", srv.port, "00000000", count=1)
			for _j in range(40):
				if not srv.running:
					break
				time.sleep(0.1)
			self.assertFalse(srv.running)
			self.assertEqual(srv.stop_reason, "locked")
			with self.assertRaises(L.LanSpeedError):
				L.measure_latency("127.0.0.1", srv.port, "11112222", count=1)
		finally:
			srv.stop()

	def test_nonce_changes_so_a_captured_answer_is_useless(self):
		srv = servidor()
		try:
			a = socket.create_connection(("127.0.0.1", srv.port), timeout=3)
			hello_a = _ler_msg(a)
			mac_a = L._mac(srv.token, hello_a["nonce"], "ping", 1, 1)
			a.close()
			b = socket.create_connection(("127.0.0.1", srv.port), timeout=3)
			hello_b = _ler_msg(b)
			self.assertNotEqual(hello_a["nonce"], hello_b["nonce"])
			_msg(b, {"mode": "ping", "secs": 1, "count": 1, "mac": mac_a})  # repeticao
			self.assertEqual(_ler_msg(b), {"ok": False, "err": "auth"})
			b.close()
		finally:
			srv.stop()

	def _ataca_e_confere(self, srv, enviar):
		"""Manda lixo numa conexao e confere que o servidor sobrevive."""
		c = socket.create_connection(("127.0.0.1", srv.port), timeout=3)
		try:
			_ler_msg(c)
			enviar(c)
			c.settimeout(3)
			try:
				while c.recv(4096):
					pass
			except OSError:
				pass
		finally:
			c.close()
		self.assertEqual(L.measure_latency("127.0.0.1", srv.port, srv.token, count=2)["recv"], 2)

	def test_malformed_messages_do_not_hurt_the_server(self):
		srv = servidor()
		try:
			ataques = [
				lambda c: c.sendall(b"\xff\xff" + b"x" * 100),                       # tamanho gigante
				lambda c: c.sendall(struct.pack(">H", 0)),                           # tamanho zero
				lambda c: c.sendall(struct.pack(">H", 5) + b"{nope"),                # JSON quebrado
				lambda c: c.sendall(struct.pack(">H", 4) + b"[1,2]"[:4]),            # nao e objeto
				lambda c: _msg(c, {"mode": "rm -rf", "secs": 1, "count": 0, "mac": "x"}),
				lambda c: _msg(c, {"mode": "down", "secs": 99999, "count": 0, "mac": "x"}),
				lambda c: _msg(c, {"mode": "down", "secs": True, "count": 0, "mac": "x"}),
				lambda c: _msg(c, {"mode": "down", "secs": "5", "count": 0, "mac": "x"}),
				lambda c: _msg(c, {"mode": "ping", "secs": 1, "count": 10 ** 9, "mac": "x"}),
				lambda c: _msg(c, {"mode": "down", "secs": 1, "count": 0, "mac": "é" * 500}),
				lambda c: _msg(c, {"mode": "down", "secs": 1, "count": 0, "mac": None}),
				lambda c: c.sendall(b"\x00\x02\xc3\x28"),                            # UTF-8 invalido
			]
			for ataque in ataques:
				self._ataca_e_confere(srv, ataque)
		finally:
			srv.stop()

	def test_no_data_sent_before_authentication(self):
		srv = servidor()
		try:
			c = socket.create_connection(("127.0.0.1", srv.port), timeout=3)
			hello = _ler_msg(c)
			self.assertEqual(set(hello), {"v", "nonce"})   # nada alem do desafio
			c.settimeout(0.5)
			with self.assertRaises(socket.timeout):
				c.recv(1)
			c.close()
		finally:
			srv.stop()

	def test_no_transfer_without_go_byte(self):
		srv = servidor()
		try:
			c = socket.create_connection(("127.0.0.1", srv.port), timeout=3)
			hello = _ler_msg(c)
			_msg(c, {"mode": "down", "secs": 5, "count": 0, "mac": L._mac(srv.token, hello["nonce"], "down", 5, 0)})
			self.assertEqual(_ler_msg(c), {"ok": True})
			c.settimeout(0.7)
			with self.assertRaises(socket.timeout):  # autenticou, mas sem "G" nao vem dado
				c.recv(1)
			c.close()
		finally:
			srv.stop()

	def test_remote_not_allowed_is_dropped(self):
		srv = servidor(allow_ip="10.9.9.9")
		eventos = []
		srv._on_event = lambda t, d: eventos.append(t)
		try:
			c = socket.create_connection(("127.0.0.1", srv.port), timeout=3)
			c.settimeout(3)
			self.assertEqual(c.recv(10), b"")        # fechada, sem nem o desafio
			c.close()
			self.assertIn("rejected", eventos)
		finally:
			srv.stop()

	def test_public_address_is_dropped(self):
		srv = servidor()
		try:
			with mock.patch.object(L, "peer_allowed", wraps=lambda ip, allow=None: ip == "8.8.8.8"):
				c = socket.create_connection(("127.0.0.1", srv.port), timeout=3)
				c.settimeout(3)
				self.assertEqual(c.recv(10), b"")
				c.close()
		finally:
			srv.stop()

	def test_connection_limit(self):
		srv = servidor()
		abertas = []
		try:
			for _i in range(L.MAX_STREAMS):
				c = socket.create_connection(("127.0.0.1", srv.port), timeout=3)
				_ler_msg(c)  # segura a conexao, sem responder
				abertas.append(c)
			extra = socket.create_connection(("127.0.0.1", srv.port), timeout=3)
			extra.settimeout(3)
			self.assertEqual(extra.recv(10), b"")    # a quinta e recusada
			extra.close()
		finally:
			for c in abertas:
				c.close()
			srv.stop()

	def test_silent_client_is_dropped_by_handshake_timeout(self):
		with mock.patch.object(L, "HANDSHAKE_TIMEOUT", 0.4):
			srv = servidor()
			try:
				c = socket.create_connection(("127.0.0.1", srv.port), timeout=3)
				_ler_msg(c)
				c.settimeout(3)
				t0 = time.perf_counter()
				self.assertEqual(c.recv(10), b"")
				self.assertLess(time.perf_counter() - t0, 2)
				c.close()
			finally:
				srv.stop()

	def test_stops_itself_when_idle(self):
		srv = servidor(idle_timeout=0.8)
		eventos = []
		srv._on_event = lambda t, d: eventos.append((t, d))
		for _i in range(40):
			if not srv.running:
				break
			time.sleep(0.1)
		self.assertFalse(srv.running)
		self.assertEqual(srv.stop_reason, "idle")
		self.assertIn(("stopped", {"reason": "idle"}), eventos)

	def test_stop_is_idempotent_and_frees_port(self):
		srv = servidor()
		porta = srv.port
		srv.stop()
		srv.stop()
		with self.assertRaises(OSError):
			socket.create_connection(("127.0.0.1", porta), timeout=1)

	def test_server_binds_only_where_asked(self):
		srv = servidor(host="127.0.0.1")
		try:
			self.assertEqual(srv._sock.getsockname()[0], "127.0.0.1")
		finally:
			srv.stop()

	def test_bad_token_argument(self):
		with self.assertRaises(ValueError):
			L.LanSpeedServer(token="123")


class StandaloneScriptTests(unittest.TestCase):
	"""O arquivo precisa funcionar SOZINHO (copiado para outro computador)."""

	def test_cli_serve_and_test_end_to_end(self):
		tmp = tempfile.mkdtemp()
		try:
			copia = os.path.join(tmp, "nt_speed_server.py")
			shutil.copyfile(os.path.join(ROOT, "networkToolsLib", "lanspeed.py"), copia)
			s = socket.socket()
			s.bind(("127.0.0.1", 0))
			porta = s.getsockname()[1]
			s.close()
			srv = subprocess.Popen([sys.executable, "-I", "-u", copia, "serve", "--port", str(porta), "--idle", "30"],
				cwd=tmp, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
			try:
				codigo = None
				for _i in range(30):
					linha = srv.stdout.readline()
					if linha.startswith("Codigo:"):
						codigo = linha.split(":", 1)[1].strip()
						break
				self.assertIsNotNone(codigo)
				out = subprocess.run([sys.executable, "-I", copia, "test", "127.0.0.1", "--code", *codigo.split(),
					"--port", str(porta), "--secs", "1"], cwd=tmp, capture_output=True, text=True,
					encoding="utf-8", timeout=60)
				self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
				self.assertIn("Download:", out.stdout)
				self.assertIn("Upload:", out.stdout)
				self.assertIn("Latencia:", out.stdout)
				errado = subprocess.run([sys.executable, "-I", copia, "test", "127.0.0.1", "--code", "0000", "0000",
					"--port", str(porta), "--secs", "1"], cwd=tmp, capture_output=True, text=True,
					encoding="utf-8", timeout=60)
				self.assertNotEqual(errado.returncode, 0)
			finally:
				srv.terminate()
				srv.wait(timeout=10)
		finally:
			shutil.rmtree(tmp, ignore_errors=True)

	def test_module_has_no_project_imports(self):
		import ast
		with open(os.path.join(ROOT, "networkToolsLib", "lanspeed.py"), encoding="utf-8") as f:
			arvore = ast.parse(f.read())
		permitidos = set(sys.stdlib_module_names) if hasattr(sys, "stdlib_module_names") else None
		for n in ast.walk(arvore):
			if isinstance(n, ast.ImportFrom):
				self.fail("import relativo/from em lanspeed.py: %s" % n.module)
			if isinstance(n, ast.Import) and permitidos is not None:
				for a in n.names:
					self.assertIn(a.name.split(".")[0], permitidos, a.name)


class CompatibilidadeComONVDATests(unittest.TestCase):
	"""O NVDA vem congelado e nao traz toda a biblioteca padrao (o NVDA 2024.3 nao tem "secrets":
	o complemento nem carregava). Importes no topo dos modulos so da lista abaixo, que e a usada
	nas versoes que funcionaram e a confirmada pelos logs. Para incluir um modulo novo, primeiro
	confirme que o NVDA minimo suportado o traz (ou importe dentro da funcao, com try/except)."""

	PERMITIDOS = {
		"base64", "collections", "concurrent.futures", "contextlib", "csv", "ctypes", "ctypes.wintypes", "datetime",
		"hashlib", "http.client", "io", "ipaddress", "json", "math", "ntpath", "os", "random", "re", "shutil", "socket",
		"ssl", "statistics", "struct", "subprocess", "sys", "tempfile", "threading", "time", "urllib.error",
		"urllib.parse", "urllib.request", "webbrowser",
	}

	def test_modulos_do_topo_existem_no_nvda_minimo(self):
		import ast
		achados = {}
		arquivos = [os.path.join(ROOT, "globalPlugins", "networkTools.py")] + [
			os.path.join(ROOT, "networkToolsLib", f) for f in os.listdir(os.path.join(ROOT, "networkToolsLib")) if f.endswith(".py")]
		for caminho in arquivos:
			with open(caminho, encoding="utf-8") as f:
				for n in ast.parse(f.read()).body:
					nomes = []
					if isinstance(n, ast.Import):
						nomes = [a.name for a in n.names]
					elif isinstance(n, ast.ImportFrom) and n.level == 0 and n.module:
						nomes = [n.module]
					for nome in nomes:
						if nome.split(".")[0] in sys.stdlib_module_names and nome not in self.PERMITIDOS:
							achados.setdefault(nome, []).append(os.path.basename(caminho))
		self.assertEqual(achados, {}, "modulo da biblioteca padrao fora da lista permitida (ver o texto da classe)")

	def test_hmac_proprio_igual_ao_da_biblioteca_padrao(self):
		import hmac
		import hashlib
		for chave in (b"12345678", b"", b"x" * 64, b"y" * 100):
			for msg in (b"", b"abc", b"n|down|8|0", bytes(range(200))):
				esperado = hmac.new(chave, msg, hashlib.sha256).hexdigest()
				self.assertEqual(L._hmac_sha256_hex(chave, msg), esperado)

	def test_comparacao_em_tempo_constante(self):
		self.assertTrue(L._iguais(b"abc", b"abc"))
		self.assertFalse(L._iguais(b"abc", b"abd"))
		self.assertFalse(L._iguais(b"abc", b"ab"))

	def test_token_e_nonce_sem_secrets(self):
		for _i in range(50):
			t = L.make_token()
			self.assertEqual(len(t), 8)
			self.assertTrue(t.isdigit())
		self.assertEqual(len({L.make_token() for _i in range(200)}) > 150, True)


if __name__ == "__main__":
	unittest.main()
