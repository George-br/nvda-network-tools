# -*- coding: utf-8 -*-
# Teste de velocidade entre dois computadores da rede local (servidor + cliente).
#
# Este arquivo e AUTOSSUFICIENTE: usa so a biblioteca padrao do Python e nao
# importa nada do NVDA nem do resto do complemento. O complemento Network
# Tools o usa como modulo (networkToolsLib/lanspeed.py) e tambem o oferece
# para ser copiado e rodado a mao em outro computador, sem NVDA:
#
#     python lanspeed.py serve                  (no computador que recebe)
#     python lanspeed.py test 192.168.1.20 --code 1234 5678   (no que testa)
#
# SEGURANCA - leia antes de mexer. O servidor abre uma porta de rede, entao:
#  * So aceita conexoes de enderecos LOCAIS (rede privada, link-local,
#    loopback, CGNAT de VPN) - nunca de um IP publico de internet - e,
#    opcionalmente, so de UM IP informado (--allow).
#  * Exige um CODIGO de 8 digitos, gerado ao ligar e mostrado so a quem ligou.
#    O codigo nunca trafega: o cliente prova que o conhece com HMAC-SHA256
#    sobre um desafio aleatorio novo a cada conexao (sem repeticao). Depois
#    de 5 tentativas erradas o servidor se desliga sozinho.
#  * Limites duros: ate 4 conexoes ao mesmo tempo, cada teste dura no maximo
#    MAX_SECS segundos, cabecalhos de no maximo 1 KB, tempo limite em toda
#    leitura/escrita, desliga sozinho por inatividade (padrao 5 minutos).
#  * O protocolo so troca JSON pequeno e blocos de bytes aleatorios: nada e
#    executado, gravado em disco nem interpretado (sem pickle/eval).
#  * Os dados NAO sao criptografados (e um teste de velocidade em rede local);
#    nao use pela internet.

import hashlib
import ipaddress
import json
import os
import random
import socket
import struct
import sys
import threading
import time

PROTOCOL_VERSION = 1
DEFAULT_PORT = 5731
MAX_SECS = 30              # duracao maxima de cada sentido, imposta pelo servidor
DEFAULT_SECS = 8
MAX_STREAMS = 4            # conexoes paralelas
MAX_PING = 50
MAX_AUTH_FAILURES = 5
HANDSHAKE_TIMEOUT = 5.0
IO_TIMEOUT = 10.0
IDLE_TIMEOUT = 300.0
MAX_MSG = 1024
_BLOCK = os.urandom(65536)   # dados do teste: aleatorios, nao comprimiveis


class LanSpeedError(Exception):
	"""Falha do teste. `kind`: "refused", "timeout", "auth", "busy",
	"protocol", "cancelled", "network"."""

	def __init__(self, kind, detail=""):
		super().__init__("%s: %s" % (kind, detail) if detail else kind)
		self.kind = kind
		self.detail = detail


# ---------------------------------------------------------------------------
# Codigo de pareamento
# ---------------------------------------------------------------------------

# O NVDA vem congelado (library.zip) e nao traz todos os modulos da biblioteca padrao:
# "secrets" nao existe no NVDA 2024.3 e derrubava o carregamento do complemento inteiro
# (confirmado no log); "hmac" e "argparse" tambem podem faltar. Aqui so se usa o que o NVDA traz.
def make_token():
	"""Codigo de 8 digitos, aleatorio (fonte do sistema operacional), facil de ouvir e digitar."""
	return "%08d" % random.SystemRandom().randrange(10 ** 8)


def _hmac_sha256_hex(chave, msg):
	"""HMAC-SHA256 (RFC 2104) so com hashlib: o modulo hmac nao existe em todo NVDA."""
	if len(chave) > 64:
		chave = hashlib.sha256(chave).digest()
	chave = chave.ljust(64, b"\0")
	interno = hashlib.sha256(bytes(b ^ 0x36 for b in chave) + msg).digest()
	return hashlib.sha256(bytes(b ^ 0x5C for b in chave) + interno).hexdigest()


def _iguais(a, b):
	"""Comparacao em tempo constante de dois bytes."""
	if len(a) != len(b):
		return False
	r = 0
	for x, y in zip(a, b):
		r |= x ^ y
	return r == 0


def format_token(token):
	"""'12345678' -> '1234 5678' (leitura em dois grupos)."""
	t = normalize_token(token) or str(token)
	return t[:4] + " " + t[4:] if len(t) == 8 else t


def normalize_token(texto):
	"""Tira espacos e tracos; devolve os 8 digitos ou None se nao forem 8."""
	t = str(texto or "")
	# So algarismos ASCII, espacos, tracos e pontos (nada de outros
	# "digitos" Unicode, que o protocolo nao sabe codificar).
	if any(c not in "0123456789 -." for c in t):
		return None
	d = "".join(c for c in t if c in "0123456789")
	return d if len(d) == 8 else None


def _mac(token, nonce, mode, secs, count):
	msg = ("%s|%s|%d|%d" % (nonce, mode, secs, count)).encode("ascii")
	return _hmac_sha256_hex(token.encode("ascii"), msg)


# ---------------------------------------------------------------------------
# Mensagens (JSON pequeno, com tamanho na frente)
# ---------------------------------------------------------------------------

def _recv_exact(sock, n):
	partes = []
	faltam = n
	while faltam > 0:
		chunk = sock.recv(faltam)
		if not chunk:
			raise LanSpeedError("protocol", "conexao encerrada")
		partes.append(chunk)
		faltam -= len(chunk)
	return b"".join(partes)


def _send_msg(sock, obj):
	dados = json.dumps(obj, separators=(",", ":")).encode("utf-8")
	if len(dados) > MAX_MSG:
		raise LanSpeedError("protocol", "mensagem grande demais")
	sock.sendall(struct.pack(">H", len(dados)) + dados)


def _recv_msg(sock):
	(n,) = struct.unpack(">H", _recv_exact(sock, 2))
	if n == 0 or n > MAX_MSG:
		raise LanSpeedError("protocol", "tamanho de mensagem invalido")
	try:
		obj = json.loads(_recv_exact(sock, n).decode("utf-8"))
	except (ValueError, UnicodeDecodeError):
		raise LanSpeedError("protocol", "mensagem invalida")
	if not isinstance(obj, dict):
		raise LanSpeedError("protocol", "mensagem invalida")
	return obj


def _int_in(valor, minimo, maximo):
	"""Inteiro de verdade (nao bool, nao texto) dentro da faixa, ou None."""
	if isinstance(valor, bool) or not isinstance(valor, int):
		return None
	return valor if minimo <= valor <= maximo else None


def peer_allowed(ip, allow_ip=None):
	"""True se `ip` pode usar o servidor: so enderecos locais (nunca IP
	publico de internet) e, se `allow_ip` foi informado, so ele."""
	try:
		addr = ipaddress.ip_address(ip.split("%")[0])
	except ValueError:
		return False
	if getattr(addr, "ipv4_mapped", None):
		addr = addr.ipv4_mapped
	if allow_ip:
		try:
			return addr == ipaddress.ip_address(str(allow_ip).split("%")[0])
		except ValueError:
			return False
	if addr.is_loopback or addr.is_link_local or addr.is_private:
		return True
	# CGNAT (100.64.0.0/10): VPNs como Tailscale; nao e IP publico.
	return addr.version == 4 and addr in ipaddress.ip_network("100.64.0.0/10")


# ---------------------------------------------------------------------------
# Servidor
# ---------------------------------------------------------------------------

class LanSpeedServer:
	"""Servidor do teste. Uso: s = LanSpeedServer(); s.start(); ...; s.stop().

	on_event(tipo, dados) e chamado de threads internas (nunca deve
	bloquear): "started" {port, token}, "connection" {ip}, "test" {ip,
	mode}, "auth_fail" {ip}, "rejected" {ip}, "stopped" {reason}. Razoes de
	parada: "stopped" (pedido), "idle", "locked" (codigo errado demais)."""

	def __init__(self, token=None, port=DEFAULT_PORT, host="0.0.0.0", allow_ip=None,
			idle_timeout=IDLE_TIMEOUT, max_secs=MAX_SECS, on_event=None):
		self.token = normalize_token(token) if token else make_token()
		if not self.token:
			raise ValueError("codigo deve ter 8 digitos")
		self.port = port
		self.host = host
		self.allow_ip = allow_ip or None
		self.idle_timeout = idle_timeout
		self.max_secs = min(int(max_secs), MAX_SECS)
		self._on_event = on_event
		self._sock = None
		self._thread = None
		self._stop = threading.Event()
		self._lock = threading.Lock()
		self._active = 0
		self._falhas = 0
		self._ultima_atividade = time.monotonic()
		self.stop_reason = None

	@property
	def running(self):
		return self._thread is not None and self._thread.is_alive() and not self._stop.is_set()

	def _emit(self, tipo, **dados):
		if self._on_event is not None:
			try:
				self._on_event(tipo, dados)
			except Exception:
				pass

	def start(self):
		s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
		try:
			# No Windows, SO_REUSEADDR deixaria OUTRO programa roubar a porta.
			if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
				s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
			s.bind((self.host, self.port))
			s.listen(4)
			s.settimeout(0.5)
		except OSError:
			s.close()
			raise
		self._sock = s
		self.port = s.getsockname()[1]
		self._ultima_atividade = time.monotonic()
		self._thread = threading.Thread(target=self._accept_loop, name="LanSpeedServer", daemon=True)
		self._thread.start()
		self._emit("started", port=self.port, token=self.token)

	def stop(self, reason="stopped"):
		with self._lock:
			if self._stop.is_set():
				return
			self.stop_reason = reason
			self._stop.set()
		try:
			if self._sock is not None:
				self._sock.close()
		except OSError:
			pass
		if self._thread is not None and self._thread is not threading.current_thread():
			self._thread.join(timeout=3)
		self._emit("stopped", reason=reason)

	def _accept_loop(self):
		while not self._stop.is_set():
			try:
				conn, addr = self._sock.accept()
			except socket.timeout:
				if (self.idle_timeout and self._active == 0
						and time.monotonic() - self._ultima_atividade > self.idle_timeout):
					self.stop("idle")
					return
				continue
			except OSError:
				return
			ip = addr[0]
			with self._lock:
				permitido = peer_allowed(ip, self.allow_ip) and self._active < MAX_STREAMS
				if permitido:
					self._active += 1
			if not permitido:
				self._emit("rejected", ip=ip)
				try:
					conn.close()
				except OSError:
					pass
				continue
			self._ultima_atividade = time.monotonic()
			threading.Thread(target=self._serve_one, args=(conn, ip), daemon=True).start()

	def _serve_one(self, conn, ip):
		try:
			conn.settimeout(HANDSHAKE_TIMEOUT)
			try:
				conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
			except OSError:
				pass
			self._emit("connection", ip=ip)
			nonce = os.urandom(16).hex()
			_send_msg(conn, {"v": PROTOCOL_VERSION, "nonce": nonce})
			msg = _recv_msg(conn)
			mode = msg.get("mode")
			secs = _int_in(msg.get("secs"), 1, MAX_SECS)
			count = _int_in(msg.get("count"), 0, MAX_PING)
			mac = msg.get("mac")
			if mode not in ("down", "up", "ping") or secs is None or count is None \
					or not isinstance(mac, str) or len(mac) > 128:
				raise LanSpeedError("protocol", "pedido invalido")
			esperado = _mac(self.token, nonce, mode, secs, count)
			if not _iguais(mac.encode("ascii", "replace"), esperado.encode("ascii")):
				self._emit("auth_fail", ip=ip)
				with self._lock:
					self._falhas += 1
					travar = self._falhas >= MAX_AUTH_FAILURES
				try:
					_send_msg(conn, {"ok": False, "err": "auth"})
				except Exception:
					pass
				if travar:
					threading.Thread(target=self.stop, args=("locked",), daemon=True).start()
				return
			secs = min(secs, self.max_secs)
			_send_msg(conn, {"ok": True})
			conn.settimeout(IO_TIMEOUT)
			if _recv_exact(conn, 1) != b"G":
				raise LanSpeedError("protocol", "inicio esperado")
			self._emit("test", ip=ip, mode=mode)
			if mode == "ping":
				self._do_ping(conn, count)
			elif mode == "down":
				self._do_down(conn, secs)
			else:
				self._do_up(conn, secs)
		except (LanSpeedError, OSError):
			pass
		finally:
			try:
				conn.close()
			except OSError:
				pass
			with self._lock:
				self._active -= 1
			self._ultima_atividade = time.monotonic()

	def _do_ping(self, conn, count):
		for _i in range(count + 1):  # +1: aquecimento
			conn.sendall(_recv_exact(conn, 8))

	def _do_down(self, conn, secs):
		fim = time.monotonic() + secs
		while time.monotonic() < fim and not self._stop.is_set():
			conn.sendall(_BLOCK)
		try:
			conn.shutdown(socket.SHUT_WR)
		except OSError:
			pass

	def _do_up(self, conn, secs):
		prazo = time.monotonic() + secs + 3
		total = 0
		primeiro = ultimo = None
		while time.monotonic() < prazo and not self._stop.is_set():
			chunk = conn.recv(65536)
			if not chunk:
				break
			agora = time.perf_counter()
			if primeiro is None:
				primeiro = agora
			ultimo = agora
			total += len(chunk)
		dur = (ultimo - primeiro) if primeiro is not None else 0.0
		_send_msg(conn, {"bytes": total, "secs": round(dur, 6)})


# ---------------------------------------------------------------------------
# Cliente
# ---------------------------------------------------------------------------

def _open(host, port, token, mode, secs, count, timeout):
	"""Conecta, prova o codigo e devolve o soquete pronto (falta so o "G")."""
	try:
		s = socket.create_connection((host, port), timeout=timeout)
	except socket.timeout:
		raise LanSpeedError("timeout", "sem resposta de %s:%s" % (host, port))
	except OSError as e:
		raise LanSpeedError("refused", str(e))
	try:
		s.settimeout(timeout)
		try:
			s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
		except OSError:
			pass
		hello = _recv_msg(s)
		if hello.get("v") != PROTOCOL_VERSION or not isinstance(hello.get("nonce"), str):
			raise LanSpeedError("protocol", "servidor incompativel")
		_send_msg(s, {"mode": mode, "secs": secs, "count": count,
			"mac": _mac(token, hello["nonce"], mode, secs, count)})
		resp = _recv_msg(s)
		if not resp.get("ok"):
			raise LanSpeedError("auth" if resp.get("err") == "auth" else "protocol", str(resp.get("err", "")))
		return s
	except socket.timeout:
		s.close()
		raise LanSpeedError("timeout", "o servidor nao respondeu")
	except OSError as e:
		s.close()
		raise LanSpeedError("network", str(e))
	except LanSpeedError:
		s.close()
		raise


def measure_latency(host, port, token, count=20, timeout=5.0, cancel=None):
	"""Latencia por pequenas mensagens de ida e volta. Devolve um dict
	{avg, min, max, jitter, loss, recv, sent} (ms; None sem respostas)."""
	count = max(1, min(int(count), MAX_PING))
	s = _open(host, port, token, "ping", 1, count, timeout)
	rtts = []
	try:
		s.settimeout(1.5)
		s.sendall(b"G")
		for i in range(count + 1):
			if cancel is not None and cancel.is_set():
				raise LanSpeedError("cancelled")
			t0 = time.perf_counter()
			try:
				s.sendall(struct.pack(">Q", i))
				_recv_exact(s, 8)
			except (socket.timeout, OSError, LanSpeedError):
				# Depois de uma perda a conversa sai de sincronia: o resto conta como perdido.
				break
			if i > 0:  # a primeira (aquecimento) nao entra
				rtts.append((time.perf_counter() - t0) * 1000)
	finally:
		s.close()
	recv = len(rtts)
	perdidos = count - recv
	if not rtts:
		return {"avg": None, "min": None, "max": None, "jitter": None,
			"loss": 100, "recv": 0, "sent": count}
	difs = [abs(a - b) for a, b in zip(rtts[1:], rtts)]
	return {"avg": round(sum(rtts) / recv, 2), "min": round(min(rtts), 2), "max": round(max(rtts), 2),
		"jitter": round(sum(difs) / len(difs), 2) if difs else 0.0,
		"loss": round(perdidos * 100 / count), "recv": recv, "sent": count}


def _grupo(streams, funcao):
	"""Roda `funcao(i, barreira, estado, lock)` em `streams` threads; todas
	esperam na barreira antes de comecar a transferir (inicio comum)."""
	lock = threading.Lock()
	estado = {"inicio": None, "erro": None, "bytes": 0, "fim": 0.0, "dur": 0.0}
	barreira = threading.Barrier(streams) if streams > 1 else None
	if streams <= 1:
		funcao(0, barreira, estado, lock)
	else:
		ts = [threading.Thread(target=funcao, args=(i, barreira, estado, lock), daemon=True)
			for i in range(streams)]
		for t in ts:
			t.start()
		for t in ts:
			t.join()
	return estado


def _pronto(barreira, estado, lock, timeout):
	if barreira is not None:
		try:
			barreira.wait(timeout)
		except threading.BrokenBarrierError:
			pass
	with lock:
		if estado["inicio"] is None:
			estado["inicio"] = time.perf_counter()


def measure_download(host, port, token, secs=DEFAULT_SECS, streams=1, timeout=5.0,
		cancel=None, progress=None):
	"""Recebe dados do servidor por `secs` segundos. Devolve (mbps, erro)."""
	secs = max(1, min(int(secs), MAX_SECS))
	streams = max(1, min(int(streams), MAX_STREAMS))

	def uma(i, barreira, estado, lock):
		try:
			s = _open(host, port, token, "down", secs, 0, timeout)
		except LanSpeedError as e:
			if barreira is not None:
				barreira.abort()
			with lock:
				estado["erro"] = estado["erro"] or e
			return
		try:
			s.settimeout(IO_TIMEOUT)
			_pronto(barreira, estado, lock, timeout * 2)
			s.sendall(b"G")
			total = 0
			ultimo_tick = time.perf_counter()
			limite = estado["inicio"] + secs + 5
			while True:
				if cancel is not None and cancel.is_set():
					with lock:
						estado["erro"] = estado["erro"] or LanSpeedError("cancelled")
					return
				if time.perf_counter() > limite:
					break
				chunk = s.recv(262144)
				if not chunk:
					break
				total += len(chunk)
				agora = time.perf_counter()
				with lock:
					estado["fim"] = max(estado["fim"], agora)
				if progress is not None and i == 0 and agora - ultimo_tick >= 0.1:
					progress.tick(int((agora - ultimo_tick) * 1000))
					ultimo_tick = agora
			with lock:
				estado["bytes"] += total
		except (OSError, LanSpeedError) as e:
			with lock:
				estado["erro"] = estado["erro"] or (e if isinstance(e, LanSpeedError) else LanSpeedError("network", str(e)))
		finally:
			s.close()

	estado = _grupo(streams, uma)
	if estado["erro"] is not None and estado["bytes"] == 0:
		return None, estado["erro"]
	dur = estado["fim"] - (estado["inicio"] or 0)
	if estado["bytes"] == 0 or dur <= 0:
		return None, LanSpeedError("protocol", "nenhum dado recebido")
	return estado["bytes"] * 8 / dur / 1e6, None


def measure_upload(host, port, token, secs=DEFAULT_SECS, streams=1, timeout=5.0,
		cancel=None, progress=None):
	"""Envia dados ao servidor por `secs` segundos; a velocidade vem do que o
	SERVIDOR recebeu (como no iperf). Devolve (mbps, erro)."""
	secs = max(1, min(int(secs), MAX_SECS))
	streams = max(1, min(int(streams), MAX_STREAMS))

	def uma(i, barreira, estado, lock):
		try:
			s = _open(host, port, token, "up", secs, 0, timeout)
		except LanSpeedError as e:
			if barreira is not None:
				barreira.abort()
			with lock:
				estado["erro"] = estado["erro"] or e
			return
		try:
			s.settimeout(IO_TIMEOUT)
			_pronto(barreira, estado, lock, timeout * 2)
			s.sendall(b"G")
			fim = estado["inicio"] + secs
			ultimo_tick = time.perf_counter()
			while time.perf_counter() < fim:
				if cancel is not None and cancel.is_set():
					with lock:
						estado["erro"] = estado["erro"] or LanSpeedError("cancelled")
					return
				s.sendall(_BLOCK)
				agora = time.perf_counter()
				if progress is not None and i == 0 and agora - ultimo_tick >= 0.1:
					progress.tick(int((agora - ultimo_tick) * 1000))
					ultimo_tick = agora
			s.shutdown(socket.SHUT_WR)
			s.settimeout(secs + 8)
			resp = _recv_msg(s)
			b = _int_in(resp.get("bytes"), 0, 1 << 50)
			d = resp.get("secs")
			if b is None or isinstance(d, bool) or not isinstance(d, (int, float)) or d < 0:
				raise LanSpeedError("protocol", "resposta invalida")
			with lock:
				estado["bytes"] += b
				estado["dur"] = max(estado["dur"], float(d))
		except (OSError, LanSpeedError) as e:
			with lock:
				estado["erro"] = estado["erro"] or (e if isinstance(e, LanSpeedError) else LanSpeedError("network", str(e)))
		finally:
			s.close()

	estado = _grupo(streams, uma)
	if estado["erro"] is not None and estado["bytes"] == 0:
		return None, estado["erro"]
	if estado["bytes"] == 0 or estado["dur"] <= 0:
		return None, LanSpeedError("protocol", "o servidor nao recebeu dados")
	return estado["bytes"] * 8 / estado["dur"] / 1e6, None


def run_test(host, port, token, secs=DEFAULT_SECS, streams=1, cancel=None, progress=None,
		on_stage=None):
	"""Teste completo: latencia, download e upload. Devolve um dict com
	"latency" (dict de measure_latency ou None), "download_mbps",
	"upload_mbps", "download_error", "upload_error" (LanSpeedError ou None),
	"error" (LanSpeedError se nem a latencia conectou) e "cancelled"."""
	token = normalize_token(token)
	if not token:
		raise LanSpeedError("auth", "codigo invalido")

	def etapa(n):
		if on_stage:
			try:
				on_stage(n)
			except Exception:
				pass
	r = {"latency": None, "download_mbps": None, "upload_mbps": None,
		"download_error": None, "upload_error": None, "error": None, "cancelled": False}
	try:
		etapa("latency")
		r["latency"] = measure_latency(host, port, token, cancel=cancel)
		if progress is not None:
			progress.tick(1000)
	except LanSpeedError as e:
		if e.kind == "cancelled":
			r["cancelled"] = True
		else:
			r["error"] = e
		return r
	for nome, func in (("download", measure_download), ("upload", measure_upload)):
		if cancel is not None and cancel.is_set():
			r["cancelled"] = True
			return r
		etapa(nome)
		mbps, err = func(host, port, token, secs=secs, streams=streams, cancel=cancel, progress=progress)
		if err is not None and err.kind == "cancelled":
			r["cancelled"] = True
			return r
		r[nome + "_mbps"] = mbps
		r[nome + "_error"] = err
	return r


# ---------------------------------------------------------------------------
# Linha de comando (uso fora do NVDA)
# ---------------------------------------------------------------------------

def _local_ips():
	"""IPs deste computador (so informativo, para dizer ao outro lado)."""
	ips = set()
	try:
		for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
			ips.add(info[4][0])
	except OSError:
		pass
	try:
		with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
			s.connect(("10.255.255.255", 1))  # nao envia nada: so descobre a rota
			ips.add(s.getsockname()[0])
	except OSError:
		pass
	return sorted(i for i in ips if not i.startswith("127."))


def _cmd_serve(args):
	def evento(tipo, d):
		if tipo == "connection":
			print("Conexao de %s." % d["ip"], flush=True)
		elif tipo == "test":
			print("%s fez um teste (%s)." % (d["ip"], d["mode"]), flush=True)
		elif tipo == "auth_fail":
			print("Codigo errado vindo de %s." % d["ip"], flush=True)
		elif tipo == "rejected":
			print("Conexao recusada de %s (fora da rede local ou nao permitido)." % d["ip"], flush=True)
	srv = LanSpeedServer(port=args.port, allow_ip=args.allow, idle_timeout=args.idle, on_event=evento)
	try:
		srv.start()
	except OSError as e:
		print("Nao foi possivel abrir a porta %s: %s" % (args.port, e))
		return 1
	print("Servidor de velocidade ligado.")
	print("Porta: %d" % srv.port)
	print("Codigo: %s" % format_token(srv.token))
	ips = _local_ips()
	if ips:
		print("IP deste computador: %s" % ", ".join(ips))
	print("Permitido apenas para: %s" % (args.allow or "qualquer computador da rede local"))
	print("Desliga sozinho depois de %d segundos sem uso. Ctrl+C desliga agora." % args.idle)
	try:
		while srv.running:
			time.sleep(0.5)
	except KeyboardInterrupt:
		pass
	srv.stop()
	motivos = {"idle": "por inatividade", "locked": "por excesso de codigos errados"}
	print("Servidor desligado%s." % ((" " + motivos[srv.stop_reason]) if srv.stop_reason in motivos else ""))
	return 0


def _cmd_test(args):
	code = normalize_token(" ".join(args.code))
	if not code:
		print("O codigo deve ter 8 digitos (ex.: 1234 5678).")
		return 2
	print("Testando %s:%d por %d s em cada sentido..." % (args.host, args.port, args.secs), flush=True)
	r = run_test(args.host, args.port, code, secs=args.secs, streams=args.streams,
		on_stage=lambda n: print("  etapa: %s" % n, flush=True))
	if r["error"] is not None:
		print("Falhou: %s" % r["error"])
		return 1
	lat = r["latency"]
	if lat and lat["avg"] is not None:
		print("Latencia: media %.2f ms, minima %.2f, maxima %.2f, jitter %.2f, perda %d%%" % (
			lat["avg"], lat["min"], lat["max"], lat["jitter"], lat["loss"]))
	for nome, rot in (("download", "Download"), ("upload", "Upload")):
		if r[nome + "_mbps"] is not None:
			print("%s: %.1f Mbps" % (rot, r[nome + "_mbps"]))
		else:
			print("%s: falhou (%s)" % (rot, r[nome + "_error"]))
	return 0


def main(argv=None):
	import argparse   # so na linha de comando (o NVDA nao traz argparse em todas as versoes)
	p = argparse.ArgumentParser(description="Teste de velocidade entre dois computadores da rede local.")
	sub = p.add_subparsers(dest="cmd")
	s = sub.add_parser("serve", help="liga o servidor neste computador")
	s.add_argument("--port", type=int, default=DEFAULT_PORT)
	s.add_argument("--allow", default=None, help="aceitar so este IP")
	s.add_argument("--idle", type=int, default=int(IDLE_TIMEOUT), help="segundos sem uso ate desligar")
	t = sub.add_parser("test", help="mede a velocidade ate um servidor")
	t.add_argument("host")
	t.add_argument("--code", nargs="+", required=True, help="codigo de 8 digitos mostrado pelo servidor")
	t.add_argument("--port", type=int, default=DEFAULT_PORT)
	t.add_argument("--secs", type=int, default=DEFAULT_SECS)
	t.add_argument("--streams", type=int, default=2)
	args = p.parse_args(argv)
	if args.cmd == "serve":
		return _cmd_serve(args)
	if args.cmd == "test":
		return _cmd_test(args)
	p.print_help()
	return 2


if __name__ == "__main__":
	sys.exit(main())
