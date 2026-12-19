# -*- coding: utf-8 -*-
# Servidor HTTP local para os testes do teste de velocidade (sem internet).
import contextlib
import http.server
import threading


class _Handler(http.server.BaseHTTPRequestHandler):
	protocol_version = "HTTP/1.1"

	def log_message(self, *a):
		pass

	def do_GET(self):
		self.server.stats["conexoes_pedidos"] += 1
		n = int(self.path.split("bytes=")[1]) if "bytes=" in self.path else 0
		self.send_response(200)
		self.send_header("Content-Length", str(n))
		self.end_headers()
		restante = n
		while restante > 0:
			k = min(restante, 65536)
			self.wfile.write(b"x" * k)
			restante -= k

	def do_POST(self):
		n = int(self.headers.get("Content-Length", 0))
		lido = 0
		while lido < n:
			lido += len(self.rfile.read(min(65536, n - lido)))
		self.send_response(200)
		self.send_header("Content-Length", "0")
		self.end_headers()


@contextlib.contextmanager
def servidor_local():
	srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
	srv.daemon_threads = True
	srv.stats = {"conexoes_pedidos": 0}
	t = threading.Thread(target=srv.serve_forever, daemon=True)
	t.start()
	try:
		yield "http://127.0.0.1:%d" % srv.server_address[1], srv.stats
	finally:
		srv.shutdown()
		srv.server_close()
