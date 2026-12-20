import stubs, os, sys, time, threading, subprocess, importlib.util, types
from unittest import mock
import networkTools as NT
from networkToolsLib import firewall as fw, sysutils as su, regexes as rx, netinfo as net, pshell, probes
fails = []
def check(c, m):
    print("  [%s] %s" % ("OK" if c else "FALHA", m))
    if not c: fails.append(m)

ROOT = stubs.ROOT

print("== sysutils: sys_exe, popen_kwargs, run/run_rc")
su._SYS_EXE_CACHE.clear()
check(su.sys_exe("ping") == "ping", "fora do Windows (sem SystemRoot): devolve o nome")
import tempfile
tmp = tempfile.mkdtemp(); os.makedirs(os.path.join(tmp, "System32", "WindowsPowerShell", "v1.0"))
for f in ("ping.exe", os.path.join("WindowsPowerShell", "v1.0", "powershell.exe")):
    open(os.path.join(tmp, "System32", f), "w").close()
os.environ["SystemRoot"] = tmp; su._SYS_EXE_CACHE.clear()
check(su.sys_exe("ping") == os.path.join(tmp, "System32", "ping.exe"), "ping -> System32\\ping.exe")
check(su.sys_exe("powershell") == os.path.join(tmp, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), "powershell -> v1.0")
check(su.sys_exe("naoexiste") == "naoexiste", "inexistente: devolve o nome")
check(su.sys_exe(os.path.join("a", "b.exe")) == os.path.join("a", "b.exe"), "caminho ja informado: intacto")
del os.environ["SystemRoot"]; su._SYS_EXE_CACHE.clear()
k = su.popen_kwargs()
check(k["stdin"] == subprocess.DEVNULL and "creationflags" in k, "popen_kwargs: stdin=DEVNULL + creationflags")

seen = {}
class P:  # CompletedProcess falso
    def __init__(s, rc, out, err): s.returncode, s.stdout, s.stderr = rc, out, err
def fake_subproc(rc, out=b"", err=b""):
    def f(args, **kw):
        seen["args"], seen["kw"] = args, kw
        return P(rc, out, err)
    return f
real_run = subprocess.run
subprocess.run = fake_subproc(1, b"saida", b"erro real")
rc, txt = su.run_rc(["netsh", "x"])
check(rc == 1 and "saida" in txt and "erro real" in txt, "run_rc: rc!=0 junta stdout e stderr")
check(seen["kw"].get("stdin") == subprocess.DEVNULL, "run_rc: stdin DEVNULL repassado ao subprocess")
subprocess.run = fake_subproc(0, b"ok", b"aviso")
rc, txt = su.run_rc(["netsh", "x"])
check(rc == 0 and txt.strip() == "ok", "rc==0: so stdout")
subprocess.run = fake_subproc(2, b"", b"so erro")
ok, txt = su.run(["ping", "x"])
check(ok is True and "so erro" in txt, "run(): ok=True mesmo com rc!=0 (semantica documentada), usa stderr")
def boom(*a, **k): raise subprocess.TimeoutExpired("x", 1)
subprocess.run = boom
check(su.run_rc(["a"])[0] is None and su.run(["a"])[0] is False, "timeout: rc None / ok False")
subprocess.run = real_run

print("== sysutils: run_bg protege contra excecao e avisa")
avisos = []
su.worker_error_handler = lambda: avisos.append(1)
ev = threading.Event()
def ruim(): ev.set(); raise RuntimeError("x")
su.run_bg(ruim); ev.wait(2); time.sleep(0.2)
check(avisos == [1], "excecao no worker chama worker_error_handler")
def bom(): ev.set()
ev.clear(); su.run_bg(bom); ev.wait(2); time.sleep(0.1)
check(avisos == [1], "worker normal nao dispara aviso")
su.worker_error_handler = lambda: 1/0
ev.clear(); su.run_bg(ruim); ev.wait(2); time.sleep(0.2)
check(True, "handler que tambem falha nao derruba a thread")
su.worker_error_handler = None
ev.clear(); su.run_bg(ruim); ev.wait(2); time.sleep(0.1)
check(True, "sem handler: so log")
got = []
su.run_rc = (lambda a, t=30, admin=False: (0, "ok"))
su.run_rc_async(["x"], lambda rc, out: got.append((rc, out))); time.sleep(0.3)
check(got == [(0, "ok")], "run_rc_async entrega (rc, texto)")

print("== plugin: _back_say, _flush_run, static IP, DHCP, helper de erro")
p = NT.GlobalPlugin()
check(callable(su.worker_error_handler), "plugin registra worker_error_handler no __init__")
ordem = []
NT.wx.CallLater = lambda ms, f, *a: ordem.append(("later", ms, a))
p._return_menu = lambda: ordem.append(("menu",))
p._back_say("erro X")
check(ordem[0][0] == "later" and ordem[0][2] == ("erro X",) and ordem[1] == ("menu",), "_back_say agenda a fala ANTES de abrir o menu modal")
check(ordem[0][1] >= 300, "fala agendada com atraso >= 300 ms")

shown = []
p._show = lambda t, txt: shown.append((t, txt)); p._say = lambda t: shown.append(("say", t))
NT.su.is_admin = lambda: True
resultados = {"a": (0, "x"), "b": (1, "Aceptar."), "c": (None, "Tempo esgotado.")}
NT.su.run_rc = lambda cmd, t=30, admin=False: resultados[cmd[0]]
NT.su.run_bg = lambda f: f()
p._flush_run([(["a"], "Etapa A"), (["b"], "Etapa B"), (["c"], "Etapa C")], "Titulo")
linhas = shown[-1][1].split("\n")
check(linhas == ["OK: Etapa A", "FALHA: Etapa B", "FALHA: Etapa C"], "reparo: OK/FALHA pelo codigo de saida (antes tudo dava OK)")

# static IP: callback decide por rc
cap = {}
NT.su.run_rc_async = lambda cmd, cb, t=30, admin=False: cap.update(cmd=cmd, cb=cb, admin=admin)
p._resolve_iface = lambda: "Wi-Fi"
net.active_iface = lambda: "Wi-Fi"
net.get_ip_config = lambda i=None: {"iface": "Wi-Fi", "dhcp": True, "ipv4": "1.1.1.1", "mask": "255.255.255.0", "gateway": "1.1.1.254"}
class FakeDlg:
    def __init__(s, *a, **k): cap["kw"] = k; cap["args"] = a; s.ip, s.mask, s.gateway = "192.168.1.10", "255.255.255.0", "192.168.1.1"
    def __enter__(s): return s
    def __exit__(s, *a): return False
    def ShowModal(s): return NT.wx.ID_OK
NT.dlg.StaticIPDialog = FakeDlg
shown.clear(); p._static_ip()
check(cap["cmd"][:5] == ["netsh", "interface", "ip", "set", "address"] and cap["admin"] is True, "static: chama netsh set address via run_rc_async, marcado admin")
NT.su.run_bg = lambda f: f(); NT.time.sleep = lambda s: None
net.get_ip_config = lambda i=None: {"iface": "Wi-Fi", "dhcp": False, "ipv4": "192.168.1.10", "mask": "255.255.255.0", "gateway": "192.168.1.1"}
cap["cb"](0, "Aceptar."); check(shown[-1][0] == "IP Estático OK", "static: rc 0 + IP lido de volta = sucesso mesmo com texto traduzido")
net.get_ip_config = lambda i=None: {"iface": "Wi-Fi", "dhcp": True, "ipv4": "1.1.1.1", "mask": "255.255.255.0", "gateway": "1.1.1.254"}
cap["cb"](0, "Ok."); check(shown[-1][0] == "IP Estático solicitado" and "1.1.1.1" in shown[-1][1], "static: comando aceito mas IP diferente = aviso, nao OK")
net.get_ip_config = lambda i=None: None
cap["cb"](0, "Ok."); check(shown[-1][0] == "IP Estático solicitado" and "não foi possível confirmar" in shown[-1][1], "static: sem leitura = nao afirma OK")
cap["cb"](1, "Falha qualquer"); check(shown[-1][0] == "say" and "Erro" in shown[-1][1], "static: rc 1 = erro")
v = cap["kw"]["validate"]
check(v({"ip": "192.168.1.10", "mask": "255.255.255.0", "gateway": "192.168.1.1"}) is None, "validador: valores bons")
check(v({"ip": "abc", "mask": "255.255.255.0", "gateway": "1.1.1.1"})[1] == "ip", "validador: IP ruim -> campo ip")
check(v({"ip": "1.1.1.1", "mask": "255.0.255.0", "gateway": "1.1.1.1"})[1] == "mask", "validador: mascara nao contigua -> campo mask")
check(v({"ip": "1.1.1.1", "mask": "255.255.255.0", "gateway": ""})[1] == "gateway", "validador: gateway vazio -> campo gateway")
check(v({"ip": "::1", "mask": "255.255.255.0", "gateway": "1.1.1.1"})[1] == "ip", "validador: IPv6 nao serve para netsh ip")

# DHCP
calls = []
def rc_seq(cmd, t=30, admin=False):
    calls.append(cmd[4]); return (rc_map[cmd[4]])
NT.su.run_rc = rc_seq
rc_map = {"address": (0, ""), "dns": (0, "")}
net.get_ip_config = lambda i=None: {"iface": "Wi-Fi", "dhcp": False}
shown.clear(); p._dhcp()
check(shown[-1][0] == "DHCP OK", "dhcp: ok quando os dois comandos dao rc 0")
rc_map = {"address": (1, "Falhou aqui"), "dns": (0, "")}
shown.clear(); p._dhcp()
check(shown[-1][0] == "say" and "Falhou aqui" in shown[-1][1], "dhcp: falha no 1o comando e relatada (antes dizia DHCP OK)")
rc_map = {"address": (0, ""), "dns": (1, "dns falhou")}
shown.clear(); p._dhcp()
check(shown[-1][0] == "say" and "dns falhou" in shown[-1][1], "dhcp: falha no 2o comando e relatada")

print("== plugin: IP em uso (ARP) antes de aplicar o IP fixo")
def cfg(ip, dhcp, gw="192.168.1.1"):
    return {"iface": "Wi-Fi", "dhcp": dhcp, "ipv4": ip, "mask": "255.255.255.0", "gateway": gw}
def seq(*cfgs):
    it = list(cfgs)
    return lambda i=None: it.pop(0) if len(it) > 1 else it[0]
def sem_arp(ip, timeout=0.5):
    raise AssertionError("nao deveria sondar o ARP")
NT.su.send_arp = sem_arp

# IP fora da rede atual: aplica direto, sem sondar
net.get_ip_config = seq(cfg("1.1.1.1", True, "1.1.1.254"))
cap.clear(); shown.clear(); p._static_ip()
check("cmd" in cap, "IP fora da rede atual: aplica direto, sem sondar o ARP")
cap["cb"](0, ""); txt = shown[-1][1]
check("IP anterior: 1.1.1.1" in txt and "Máscara: 255.255.255.0" in txt and "Antes" not in txt and "Verificação" not in txt, "resultado: so o IP anterior, sem linhas extras")

# dentro da rede, ninguem responde: aplica em silencio (2 tentativas)
tent = []
NT.su.send_arp = lambda ip, timeout=0.5: tent.append(ip) or None
net.get_ip_config = seq(cfg("192.168.1.20", True))
cap.clear(); shown.clear(); p._static_ip()
check(tent == ["192.168.1.10", "192.168.1.10"] and "cmd" in cap, "mesma rede, sem resposta: 2 tentativas e aplica")
cap["cb"](0, ""); check("IP anterior: 192.168.1.20" in shown[-1][1] and "respondeu" not in shown[-1][1], "sem resposta: nenhuma mensagem sobre a checagem")

# alguem responde: pergunta (padrao Nao); recusar nao muda nada
NT.su.send_arp = lambda ip, timeout=0.5: "aa:bb:cc:dd:ee:ff"
NT.net.mac_vendor = lambda mac, oui_cache_path=None: "Fab Ltda"
p._oui_cache_path = lambda: None
perg = []; resposta = [False]
p._confirm = lambda t, m, padrao_nao=False: perg.append((t, m, padrao_nao)) or resposta[0]
ditos = []; p._back_say = lambda t: ditos.append(t)
cap.clear(); shown.clear(); p._static_ip()
check(perg and perg[0][0] == "IP já em uso" and "aa:bb:cc:dd:ee:ff - Fab Ltda" in perg[0][1] and perg[0][2] is True, "IP em uso: pergunta com MAC e fabricante, botao padrao Nao")
check("cmd" not in cap and ditos == ["Nada foi alterado."], "IP em uso: recusar nao aplica nada")
resposta[0] = True
cap.clear(); shown.clear(); p._static_ip()
check("cmd" in cap, "IP em uso: confirmar aplica")

# mesmo IP, so o gateway mudou: nao ha outro aparelho a conferir
NT.su.send_arp = sem_arp
net.get_ip_config = seq(cfg("192.168.1.10", False, "192.168.1.254"))
cap.clear(); shown.clear(); p._static_ip()
check("cmd" in cap, "mesmo IP (so o gateway mudou): aplica sem sondar")
cap["cb"](0, ""); check("IP anterior" not in shown[-1][1], "mesmo IP: sem linha de IP anterior")

print("== plugin: Renovar IP / Reparo Completo com IP estatico")
rodados = []
p._flush_run = lambda steps, title, nota=None: rodados.append(([lbl for _c, lbl in steps], title, nota))
p._resolve_iface = lambda: "Wi-Fi"
ditos.clear()
net.get_ip_config = lambda i=None: {"iface": "Wi-Fi", "dhcp": False, "ipv4": "192.168.1.10"}
p._flush_renew()
check(not rodados and len(ditos) == 1 and "IP estático" in ditos[0] and "Voltar para IP Dinâmico" in ditos[0], "Renovar IP com IP estatico: avisa e nao roda o ipconfig")
p._flush_all()
check(rodados and rodados[-1][0] == ["Cache DNS limpo", "Pilha resetada (reinicie o PC)"] and "renovação do IP foi ignorada" in rodados[-1][2], "Reparo Completo com IP estatico: roda so cache DNS e Winsock e avisa")
rodados.clear(); ditos.clear()
net.get_ip_config = lambda i=None: {"iface": "Wi-Fi", "dhcp": True, "ipv4": "192.168.1.10"}
p._flush_renew(); p._flush_all()
check(rodados[0][0] == ["IP liberado", "Novo IP solicitado"] and rodados[0][2] is None and len(rodados[1][0]) == 4 and rodados[1][2] is None and not ditos, "IP dinamico: tudo como antes, sem aviso")
rodados.clear()
net.get_ip_config = lambda i=None: {"iface": "Wi-Fi", "dhcp": None, "ipv4": "192.168.1.10"}
p._flush_renew(); net.get_ip_config = lambda i=None: None; p._flush_renew()
check(len(rodados) == 2 and not ditos, "modo desconhecido ou sem leitura: nao avisa, roda como antes")
del p._flush_run
# _flush_run: a nota aparece como linha de Aviso no resultado
NT.net.get_ip_config = lambda i=None: None
shown.clear(); NT.su.run_rc = lambda cmd, t=30, admin=False: (0, "")
p._flush_run([(["a"], "Etapa A")], "Titulo", "Texto da nota")
check(shown[-1][1] == "OK: Etapa A\nAviso: Texto da nota", "nota vira a linha Aviso no fim do resultado")

print("== plugin: Varredura em Faixa (validacao, preenchimento, confirmacao)")
v = p._faixa_valida
check(v({"ini": "10.0.0.1", "fim": "10.0.0.50"}) is None and v({"ini": "10.0.0.7", "fim": "10.0.0.7"}) is None, "faixa: valores bons (inclusive um endereco so)")
check(v({"ini": "abc", "fim": "10.0.0.5"}) == ("IP inválido em Primeiro IP: abc", "ini"), "faixa: primeiro IP invalido -> campo ini")
check(v({"ini": "10.0.0.1", "fim": "10.0.0"})[1] == "fim" and "Último IP" in v({"ini": "10.0.0.1", "fim": "10.0.0"})[0], "faixa: ultimo IP invalido -> campo fim")
check(v({"ini": "10.0.0.9", "fim": "10.0.0.1"}) == ("O primeiro IP deve ser menor ou igual ao último.", "ini"), "faixa: primeiro maior que o ultimo")
check(v({"ini": "10.0.0.0", "fim": "10.1.0.0"})[1] == "fim" and "65536" in v({"ini": "10.0.0.0", "fim": "10.1.0.0"})[0], "faixa: acima do maximo de 65536")
check(v({"ini": "10.0.0.0", "fim": "10.0.255.255"}) is None, "faixa: exatamente 65536 enderecos ainda vale")
net.local_ip = lambda: "192.168.1.50"
net.local_ipv4_network = lambda ip: NT.ipaddress.IPv4Network("192.168.1.0/24")
class FakeRange:
    resposta = ("192.168.1.1", "192.168.1.50")
    def __init__(s, parent, ini="", fim="", validate=None):
        FakeRange.args = (ini, fim); s.ini, s.fim = FakeRange.resposta
    def __enter__(s): return s
    def __exit__(s, *a): return False
    def ShowModal(s): return NT.wx.ID_OK
NT.dlg.ScanRangeDialog = FakeRange
varridas = []; p._scan = lambda faixa=None: varridas.append(faixa)
voltas = []; p._back = lambda: voltas.append(1)
perg = []; resposta = [False]
p._confirm = lambda t, m, padrao_nao=False: perg.append((t, m, padrao_nao)) or resposta[0]
p._scan_faixa()
check(FakeRange.args == ("192.168.1.1", "192.168.1.254"), "faixa: campos vem preenchidos com o trecho da rede local")
check(varridas == [(NT.ipaddress.IPv4Address("192.168.1.1"), NT.ipaddress.IPv4Address("192.168.1.50"))] and not perg, "faixa pequena: varre direto, sem confirmacao")
varridas.clear(); FakeRange.resposta = ("10.0.0.1", "10.0.10.1")
p._scan_faixa()
check(len(perg) == 1 and perg[0][0] == "Varredura em Faixa" and "2561 endereços" in perg[0][1] and "2 min 13 s" in perg[0][1] and perg[0][2] is True, "faixa grande: confirma com o tempo estimado, botao padrao Nao")
check(not varridas and voltas == [1], "faixa grande, recusou: nao varre e volta ao menu")
resposta[0] = True; perg.clear(); voltas.clear()
p._scan_faixa()
check(len(varridas) == 1 and varridas[0][1] == NT.ipaddress.IPv4Address("10.0.10.1"), "faixa grande, confirmou: varre")
NT.dlg.ScanRangeDialog = type("Cancela", (FakeRange,), {"ShowModal": lambda s: NT.wx.ID_CANCEL})
varridas.clear(); voltas.clear(); p._scan_faixa()
check(not varridas and voltas == [1], "faixa: cancelar o dialogo volta ao menu")
p._dispatch_scan("scan_range")
check(True, "dispatch aceita scan_range")
real_scan = NT.GlobalPlugin._scan
dita = []; p._back_say = lambda t: dita.append(t)
p._discover_devices = lambda faixa=None: ([], {})
NT.su.run_bg = lambda fn, *a, **k: fn()
real_scan(p, (NT.ipaddress.IPv4Address("10.0.0.1"), NT.ipaddress.IPv4Address("10.0.0.5")))
check(dita == ["Nenhum dispositivo encontrado."], "varredura sem achados volta ao menu falando a mensagem")

print("== plugin: _ping encaminha URL para o teste web e o resto para o ping")
NT.config.conf["networkTools"]["pingDefaultCount"] = 4
_pr_antes = p.__dict__.get("_ping_run")
chamadas = []; validadores = []
p._web_test = lambda u: chamadas.append(("web", u)); p._ping_run = lambda *a: chamadas.append(("ping",) + a)
def pergunta(resposta):
    def f(titulo, rot1, padrao, rot2, rot3=None, validate=None):
        validadores.append(validate); return resposta
    return f
p._ask_target_param = pergunta(("  https://exemplo.com/x ", "", "")); p._ping()
check(chamadas == [("web", "https://exemplo.com/x")], "_ping: URL vai para o teste web (sem ping)")
chamadas.clear(); p._ask_target_param = pergunta(("8.8.4.4", "2", "")); p._ping()
check(chamadas and chamadas[0][0] == "ping" and chamadas[0][1] == "8.8.4.4", "_ping: IP continua pingando")
chamadas.clear(); p._ask_target_param = pergunta(("https://exemplo.com", "", "")); p._ping(); v = validadores[-1]
check(v({"alvo": "http://", "param": "", "param2": ""}) == ("Endereço ou host inválido: http://", "alvo"), "_ping: URL sem host e recusada na validacao")
check(v({"alvo": "https://exemplo.com", "param": "", "param2": ""}) is None, "_ping: URL boa passa na validacao")
del p._web_test; del p._ask_target_param
if _pr_antes is None: del p._ping_run
else: p._ping_run = _pr_antes

print("== plugin: lista de informacao - encadear testes a partir de IP e URL")
itens = p._info_linhas("IP de destino: 93.184.216.34\nEndereço testado: https://exemplo.com/a?b=1\nRedirecionamento: 301 para http://x.org/y\nTempo total: 240 ms\nMáscara: 255.255.255.0")
check(itens[0]["ip"] == "93.184.216.34" and itens[0]["url"] is None, "info: linha com IP")
check(itens[1]["url"] == "https://exemplo.com/a?b=1" and itens[1]["ip"] is None, "info: linha com URL (inclui caminho e consulta)")
check(itens[2]["url"] == "http://x.org/y", "info: URL de um redirecionamento")
check(itens[3]["ip"] is None and itens[3]["url"] is None and itens[4]["ip"] is None, "info: sem IP/URL nas outras linhas (mascara nao conta)")
p._inf_abas = [itens]
rotulos = lambda i: [a[0] for a in p._info_acoes_para(i)]
check(rotulos(0) == ["ping", "route", "port", "copy_valor", "copy_line"], "info: IP oferece pingar, rota, porta e copiar")
check(rotulos(1) == ["web_test", "copy_valor", "copy_line"], "info: URL oferece testar o endereco web")
check(rotulos(3) == ["copy_valor", "copy_line"], "info: linha comum so copia")
NT.config.conf["networkTools"]["hiddenMenus"] = ["tracert"]
check("route" not in rotulos(0) and "port" in rotulos(0), "info: Rastreio de Rota oculto some das acoes")
NT.config.conf["networkTools"]["hiddenMenus"] = ["ping"]
check("web_test" not in rotulos(1), "info: Ping oculto tira o teste web das acoes")
NT.config.conf["networkTools"]["hiddenMenus"] = []
NT.config.conf["networkTools"]["tracertDefaultHops"] = 30; NT.config.conf["networkTools"]["pingDefaultCount"] = 4
rodou = []
p._tracert_run = lambda h, n, *a: rodou.append(("rota", h, n)); p._scan_porta = lambda ip: rodou.append(("porta", ip)); p._web_test = lambda u: rodou.append(("web", u))
p._ping_run = lambda *a: rodou.append(("ping",) + a)
p._info_executa(0, "route"); p._info_executa(0, "port"); p._info_executa(1, "web_test"); p._info_executa(0, "ping")
check(rodou[0][:2] == ("rota", "93.184.216.34") and rodou[1] == ("porta", "93.184.216.34") and rodou[2] == ("web", "https://exemplo.com/a?b=1") and rodou[3][:2] == ("ping", "93.184.216.34"), "info: cada acao chama o teste certo com o endereco da linha")
check(p._return_menu == p._show_info_list, "info: depois de uma acao o retorno e a propria lista")
del p._tracert_run, p._scan_porta, p._web_test, p._ping_run

print("== plugin: Ping Inteligente em modo web (URL)")
check(p._eh_url_web("https://exemplo.com/x") and p._eh_url_web("  HTTP://a.b") and not p._eh_url_web("8.8.8.8") and not p._eh_url_web("exemplo.com") and not p._eh_url_web(None), "so http:// ou https:// aciona o modo web")
def web(d, url="https://exemplo.com/"):
    shown.clear(); real_web = net.web_check; net.web_check = lambda u, timeout=10: d
    p._show_info = lambda t, txt, tabs=None: shown.append((t, txt))
    try: p._web_test(url)
    finally: net.web_check = real_web; del p._show_info
    return shown[-1] if shown else None
base = {"url": "https://exemplo.com/", "final_url": "https://www.exemplo.com/", "host": "www.exemplo.com", "ip": "93.184.216.34",
        "dns_ms": 12, "total_ms": 240, "error_kind": None, "status": 200,
        "chain": [{"url": "https://exemplo.com/", "status": 301, "ms": 80}, {"url": "https://www.exemplo.com/", "status": 200, "ms": 90}],
        "cert": {"subject": "exemplo.com", "issuer": "CA Teste", "not_after": "2027-01-10", "days_left": 24}}
t, txt = web(base)
check(t == "Teste Web - www.exemplo.com", "web: titulo com o host final")
check("Resultado: O site respondeu normalmente." in txt and "Código final: 200 - Sucesso" in txt and "Código de resposta" not in txt, "web: resultado e codigo final com a classe")
check("Redirecionamentos: 1, código 301" in txt and "Endereço final: https://www.exemplo.com/" in txt and txt.count("https://www.exemplo.com/") == 1, "web: um redirecionamento = quantidade e codigo; o destino so no endereco final")
linhas_web = [l.split(":")[0] for l in txt.split("\n")]
check(linhas_web.index("Redirecionamentos") < linhas_web.index("Endereço final") < linhas_web.index("Código final") < linhas_web.index("Conexão") < linhas_web.index("IP de destino") < linhas_web.index("Tempo do DNS"), "web: ordem das linhas (redirecionamentos, endereco final, codigo final, conexao, IP, tempos)")
check("Conexão: HTTPS, criptografada" in txt and "IP de destino: 93.184.216.34, internet" in txt, "web: conexao HTTPS e tipo do IP (internet)")
check("IP de destino: 93.184.216.34" in txt and "Tempo do DNS: 12 ms" in txt and "Tempo total: 240 ms" in txt, "web: IP e tempos")
check("Certificado válido até: 2027-01-10" in txt and "Certificado emitido por: CA Teste" in txt and "Aviso" not in txt, "web: certificado sem aviso com 24 dias")
two = dict(base, chain=[{"url": "http://exemplo.com/", "status": 301, "ms": 5}, {"url": "https://exemplo.com/", "status": 302, "ms": 5}, {"url": "https://www.exemplo.com/", "status": 200, "ms": 5}])
t, txt = web(two)
check("Redirecionamentos: 2" in txt and "Etapa 1: 301 para https://exemplo.com/" in txt and "Etapa 2: 302 para https://www.exemplo.com/" in txt, "web: varios redirecionamentos = quantidade e uma linha por etapa, na ordem")
t, txt = web(dict(base, final_url="http://pc.local/", url="http://pc.local/", chain=[{"url": "http://pc.local/", "status": 200, "ms": 5}], ip="192.168.1.57", local_ip="192.168.1.57"))
check("Conexão: HTTP, sem criptografia" in txt and "IP de destino: 192.168.1.57, este computador" in txt and "Redirecionamentos" not in txt, "web: HTTP sem criptografia, destino igual ao IP local = este computador, sem linha de redirecionamento")
t, txt = web(dict(base, ip="192.168.1.1", local_ip="192.168.1.50"))
check("IP de destino: 192.168.1.1, rede local" in txt, "web: IP privado = rede local")
t, txt = web(dict(base, cert=dict(base["cert"], days_left=5)))
check("Aviso: O certificado vence em 5 dias." in txt, "web: avisa quando o certificado vence em ate 14 dias")
t, txt = web(dict(base, status=404, chain=[{"url": "https://exemplo.com/", "status": 404, "ms": 50}], final_url="https://exemplo.com/"))
check("Código final: 404 - Página não encontrada" in txt and "O servidor respondeu, mas com um erro." in txt and "Endereço final" not in txt, "web: 404 e sem endereco final repetido")
t, txt = web(dict(base, status=503, chain=base["chain"][:1]))
check("503 - Erro do servidor" in txt, "web: 5xx = erro do servidor")
for kind, trecho in (("dns", "Não foi possível resolver o nome www.exemplo.com"), ("timeout", "Tempo esgotado"), ("refused", "Conexão recusada"),
        ("cert_expired", "vencido"), ("cert_name", "não vale para este endereço"), ("cert_untrusted", "emissor confiável"),
        ("cert_other", "validar o certificado"), ("tls", "conexão segura"), ("conn", "Falha ao conectar"), ("redirects", "mais de 5")):
    t, txt = web({"url": "https://exemplo.com/", "final_url": "https://exemplo.com/", "host": "www.exemplo.com", "chain": [], "status": None,
                  "ip": None, "dns_ms": None, "total_ms": 30, "cert": None, "error_kind": kind})
    check(trecho in txt.split("\n")[1] and "Código final" not in txt and "Conexão:" not in txt, "web: falha '%s' explicada em Resultado" % kind)


print("== plugin: validadores dos dialogos (capturados)")
def capture(nome, *, cls_kw="validate"):
    box = {}
    class F:
        def __init__(s, *a, **k): box.update(k)
        def __enter__(s): return s
        def __exit__(s, *a): return False
        def ShowModal(s): return 0
        def __getattr__(s, n): return ''
    setattr(NT.dlg, nome, F)
    return box
NT.su.is_admin = lambda: True
p._back = lambda: None
b = capture("CustomDNSDialog"); p._dns_apply(); v = b["validate"]
check(v({"primario": "", "secundario": ""})[1] == "primario", "DNS: primario vazio")
check(v({"primario": "8.8.8.8", "secundario": "x"})[1] == "secundario", "DNS: secundario invalido")
check(v({"primario": "8.8.8.8", "secundario": ""}) is None and v({"primario": "1.1.1.1", "secundario": "8.8.4.4"}) is None, "DNS: validos")
check(v({"primario": "2001:db8::1", "secundario": ""})[1] == "primario", "DNS: IPv6 recusado (netsh ip set dns e IPv4)")

b = capture("FirewallRuleDialog"); p._fw_create(); v = b["validate"]
check(v({"tipo": 0, "porta": "80,443", "programa": ""}) is None, "regra: lista de portas ok")
check(v({"tipo": 0, "porta": "5000-5010", "programa": ""}) is None, "regra: intervalo ok")
check(v({"tipo": 0, "porta": "70000", "programa": ""})[1] == "porta", "regra: porta invalida")
check(v({"tipo": 1, "porta": "", "programa": ""})[1] == "programa", "regra: programa vazio")
check(v({"tipo": 1, "porta": "lixo", "programa": "C:\\a.exe"}) is None, "regra por programa ignora porta")

b = capture("FirewallPortDialog"); p._fw_local_test(); v = b["validate"]
check(v({"porta": "8080"}) is None and v({"porta": "0"})[1] == "porta" and v({"porta": "²"})[1] == "porta", "teste de porta: 8080 ok, 0 e '²' recusados (antes '²' dava ValueError)")
check(p._valida_porta("²") is False and p._valida_porta("٣") is False and p._valida_porta("65535") and not p._valida_porta("65536"), "_valida_porta: so ASCII")

b = {}
class FA:
    def __init__(s, *a, **k): b.update(k); b["label"] = a
    def __enter__(s): return s
    def __exit__(s, *a): return False
    def ShowModal(s): return 0
    value = ''
NT.dlg.AskDialog = FA
p._dns_test_one(); v = b["validate"]
check(v({"valor": "8.8.8.8"}) is None and v({"valor": "8.8.8"})[1] == "valor" and v({"valor": ""}) is None, "DNS avulso: validador (vazio = cancelar)")
b.clear(); p._whois(); v = b["validate"]
check(v({"valor": "8.8.8.8"}) is None and v({"valor": "::1"}) is None and v({"valor": "x"})[1] == "valor" and v({"valor": ""}) is None, "whois: validador")

b = {}
class FT:
    def __init__(s, *a, **k): b.update(k)
    def __enter__(s): return s
    def __exit__(s, *a): return False
    def ShowModal(s): return 0
    target = param = param2 = ''
NT.dlg.TargetParamDialog = FT
NT.config.conf["networkTools"].update({"pingDefaultCount": 4, "tracertDefaultHops": 30})
p._ping(); v = b["validate"]
check(v({"alvo": "8.8.8.8", "param": "", "param2": ""}) is None, "ping: ok")
check(v({"alvo": "-t", "param": "", "param2": ""})[1] == "alvo", "ping: host comecando com '-' recusado")
check(v({"alvo": "x", "param": "", "param2": "99999"})[1] == "param2" and v({"alvo": "x", "param": "", "param2": "443"}) is None, "ping: porta TCP validada no dialogo")
b.clear(); p._tracert(); v = b["validate"]
check(v({"alvo": "google.com", "param": "", "param2": ""}) is None and v({"alvo": "-h", "param": "", "param2": ""})[1] == "alvo", "tracert: validador")

print("== plugin: _fw_rules poe o total no titulo (sem ui.message na thread)")
fw.list_listed_rules = lambda d="in", r=None: [{"nome": "n", "profiles": "x", "protocol": "TCP", "localport": "1", "action": "Allow"}] if d == "in" else []
tit = []
class _FL:
    def __init__(s, parent, title, header, labels, af, oa, initial_index=0, tabs=None): tit.append(title)
    def __enter__(s): return s
    def __exit__(s, *a): return False
    def ShowModal(s): return NT.wx.ID_CANCEL
    chosen = None; selected_index = (0, 0)
NT.dlg.ListResultDialog = _FL
p._show_firewall_menu = lambda: None
p._return_menu = lambda: None
stubs.msgs.clear()
NT.su.run_bg = lambda f: f()
p._fw_rules()
check(len(tit) == 1 and "Total: 1 regras ativas" in tit[0], "titulo traz o total: %r" % (tit,))
check(stubs.msgs == ["Consultando regras de firewall ativas, aguarde."], "so a mensagem inicial e falada (na thread principal)")

print("== pshell: cache negativo expira, UTF-8, caminho completo")
calls = []
def fake_ps(args, **kw):
    calls.append(args)
    return P(rc_ps[0], out_ps[0], b"")
rc_ps = [1]; out_ps = [b""]
subprocess.run = fake_ps
pshell._available_cache = None
check(pshell.powershell_available() is False, "falha na 1a vez -> False")
n = len(calls); check(pshell.powershell_available() is False and len(calls) == n, "dentro de 60 s nao testa de novo")
pshell._unavailable_since -= 61; rc_ps[0] = 0
check(pshell.powershell_available() is True and len(calls) == n + 1, "depois de 60 s testa de novo e passa a True")
n = len(calls); check(pshell.powershell_available() is True and len(calls) == n, "True fica em cache")
import json
out_ps[0] = b"\xef\xbb\xbf" + json.dumps({"InterfaceAlias": "Conex\u00e3o local", "Mtu": 1500}).encode("utf-8")
d = pshell.adapter_rich_diagnostics("Conex\u00e3o local")
check(d and d["InterfaceAlias"] == "Conex\u00e3o local", "acentos e BOM lidos corretamente")
cmdline = calls[-1]
check("OutputEncoding" in cmdline[-1] and cmdline[1:4] == ["-NoProfile", "-NonInteractive", "-Command"], "comando forca UTF-8 e mantem flags")
check(pshell._ps_escape("a'b") == "a''b", "escape de aspas simples preservado")
subprocess.run = real_run

print("== probes: padrao quando a sonda trava, alvos novos")
check(("2606:4700:4700::1111", 443) in probes.INET_TCP_ALVOS and ("1.1.1.1", 80) in probes.INET_TCP_ALVOS, "alvos IPv6 e porta 80 presentes")
probes.PRAZO_TOTAL = 0.3
def lento_gw(gw, res): time.sleep(2)
def lento_dns(alvo, res): time.sleep(2)
probes._sonda_gateway = lento_gw; probes._sonda_dns = lento_dns
t0 = time.monotonic(); r = probes.run_probes("8.8.8.8", "192.168.1.1", internet=False)
check(r["gw_ok"] is False and r["dns"] and r["dns"]["ok"] is False, "gateway/DNS que nao terminam no prazo = falha (nao None)")
r = probes.run_probes(None, None, internet=False)
check(r["gw_ok"] is None and r["dns"] is None, "sem gateway/alvo continua None (nao ha o que testar)")

print("== ARP: filtra broadcast/multicast e entrada invalida")
su.arp_table_native = lambda: {"192.168.1.5": "aa:bb:cc:00:00:05", "192.168.1.255": "ff:ff:ff:ff:ff:ff", "224.0.0.22": "01:00:5e:00:00:16"}
net.arp_table_native = su.arp_table_native
net.run = lambda a, timeout=5: (True, "  192.168.1.7           10-22-33-44-55-66     dynamic\n  239.255.255.250       01-00-5e-7f-ff-fa     static\n  255.255.255.255       ff-ff-ff-ff-ff-ff     static\n")
t = net.arp_table()
check(set(t) == {"192.168.1.5", "192.168.1.7"}, "so unicast: %s" % sorted(t))

print("== NotifyAddrChange assincrono")
class K32:
    def __init__(s): s.n = 0; s.closed = []
    def CreateEventW(s, *a): return 99
    def WaitForSingleObject(s, h, ms): s.n += 1; return s.ret(s.n)
    def CloseHandle(s, h): s.closed.append(h)
class IPH:
    def __init__(s): s.cancel = 0; s.regs = 0
    def NotifyAddrChange(s, h, ov): s.regs += 1; return 997
    def CancelIPChangeNotify(s, ov): s.cancel += 1; return 1
k, i = K32(), IPH()
su._net_libs = (k, i)
k.ret = lambda n: 0x102 if n < 3 else 0
check(su.wait_for_network_change(should_stop=lambda: False) is True and k.n == 3 and k.closed == [99] and i.cancel == 0, "mudanca detectada depois de 2 timeouts; evento fechado")
k.n = 0; k.closed.clear(); k.ret = lambda n: 0x102
parar = [False]
def should(): parar[0] = k.n >= 2; return parar[0]
check(su.wait_for_network_change(should_stop=should) is False and i.cancel == 1 and k.closed == [99], "should_stop: cancela a notificacao e fecha o evento")
class IPH2(IPH):
    def NotifyAddrChange(s, h, ov): return 87
su._net_libs = (K32(), IPH2())
check(su.wait_for_network_change(should_stop=lambda: False) is False, "erro da API -> False")
su._net_libs = None

print("== dialogos com wx falso: validacao no OK, foco, e teclas do menu")
class FDlg:
    def __init__(s, parent=None, title="", style=0, **k): s._t = title; s.ended = None; s.focus = None
    def GetTitle(s): return s._t
    def EndModal(s, c): s.ended = c
    def FindFocus(s): return s.focus
    def __getattr__(s, n): return mock.MagicMock()
class FText:
    def __init__(s, *a, value="", **k): s.v = value; s.focused = 0; s.sel = None
    def GetValue(s): return s.v
    def SetFocus(s): s.focused += 1
    def SetSelection(s, a, b): s.sel = (a, b)
class FRadio:
    def __init__(s, *a, choices=("TCP", "UDP"), **k): s.c = list(choices); s.i = 0
    def GetSelection(s): return s.i
    def GetStringSelection(s): return s.c[s.i]
    def SetFocus(s): pass
class FCheck:
    def __init__(s, *a, **k): s.v = True
    def GetValue(s): return s.v
    def SetValue(s, v): s.v = v
box = []
fakewx = mock.MagicMock()
fakewx.Dialog, fakewx.TextCtrl, fakewx.RadioBox, fakewx.CheckBox = FDlg, FText, FRadio, FCheck
fakewx.MessageBox = lambda *a: box.append(a)
fakewx.ID_OK, fakewx.ID_CANCEL, fakewx.OK, fakewx.ICON_ERROR = 5100, 5101, 4, 512
fakewx.WXK_RETURN, fakewx.WXK_NUMPAD_ENTER, fakewx.WXK_SPACE, fakewx.WXK_ESCAPE = 13, 370, 32, 27
fakewx.NOT_FOUND = -1
old = sys.modules["wx"]; sys.modules["wx"] = fakewx
spec = importlib.util.spec_from_file_location("dialogs_fake", ROOT + "/networkToolsLib/dialogs.py")
D = importlib.util.module_from_spec(spec); spec.loader.exec_module(D)
sys.modules["wx"] = old

d = D.AskDialog(None, "Titulo", "rotulo", "", validate=lambda v: ("Erro de teste", "valor") if v["valor"] != "ok" else None)
d._c.v = "ruim"; d._ok(None)
check(d.ended is None and d.value == "" and len(box) == 1 and box[0][0] == "Erro de teste" and box[0][1] == "Titulo", "AskDialog: erro mantem dialogo aberto e mostra mensagem")
check(d._c.focused == 1 and d._c.sel == (-1, -1), "AskDialog: foco volta ao campo e seleciona o texto")
d._c.v = " ok "; d._ok(None)
check(d.ended == 5100 and d.value == "ok", "AskDialog: valor valido fecha com OK")
d2 = D.AskDialog(None, "T", "r", "x"); d2._c.v = "qualquer"; d2._ok(None)
check(d2.ended == 5100 and d2.value == "qualquer", "AskDialog sem validador: comportamento de sempre")

box.clear()
sd = D.StaticIPDialog(None, "1.1.1.1", "255.255.255.0", "1.1.1.254",
	validate=lambda v: ("msg", "mask") if v["mask"] == "bad" else None)
sd._msk.v = "bad"; sd._ip.v = "9.9.9.9"; sd._ok(None)
check(sd.ended is None and sd._msk.focused == 1 and sd._ip.focused == 0 and sd.ip == "", "StaticIP: foco no campo da mascara, nada atribuido")
check(sd._ip.v == "9.9.9.9", "StaticIP: o que foi digitado nos outros campos permanece")
sd._msk.v = "255.255.255.0"; sd._ok(None)
check(sd.ended == 5100 and (sd.ip, sd.mask, sd.gateway) == ("9.9.9.9", "255.255.255.0", "1.1.1.254"), "StaticIP: corrigido, fecha com os 3 valores")

fd = D.FirewallRuleDialog(None, "Regra", validate=lambda v: ("porta ruim", "porta") if v["tipo"] == 0 and v["porta"] == "x" else None)
fd._porta.v = "x"; fd._ok(None)
check(fd.ended is None and fd._porta.focused == 1, "FirewallRule: porta invalida -> foco na porta")
fd._porta.v = "80,443"; fd._ok(None)
check(fd.ended == 5100 and fd.porta == "80,443", "FirewallRule: valida fecha")

td = D.TargetParamDialog(None, "Ping", "alvo", "8.8.8.8", "n", "porta", validate=lambda v: ("p", "param2") if v["param2"] == "9" else None)
td._param2.v = "9"; td._ok(None)
check(td.ended is None and td._param2.focused == 1, "TargetParam: foco em param2")
td._param2.v = ""; td._ok(None)
check(td.ended == 5100 and td.target == "8.8.8.8", "TargetParam: ok")

# MenuDialog: Enter/Espaco so na lista
md = D.MenuDialog(None, "Menu", [("a", "A"), ("b", "B")])
md._lb = mock.MagicMock(); md._lb.GetSelection.return_value = 1; md._map = ["a", "b"]
class Ev:
    def __init__(s, k): s.k = k; s.skipped = 0
    def GetKeyCode(s): return s.k
    def Skip(s): s.skipped += 1
md.focus = md._lb; e = Ev(13); md._key(e)
check(md.chosen == "b" and md.ended == 5100 and e.skipped == 0, "Menu: Enter na lista ativa o item")
md2 = D.MenuDialog(None, "Menu", [("a", "A")]); md2._lb = mock.MagicMock(); md2._lb.GetSelection.return_value = 0; md2._map = ["a"]
md2.focus = object(); e = Ev(32); md2._key(e)
check(md2.chosen is None and md2.ended is None and e.skipped == 1, "Menu: Espaco no botao Fechar NAO ativa item da lista (vai para o botao)")
e = Ev(27); md2._key(e); check(md2.ended == 5101, "Menu: Escape fecha de qualquer foco")

if __name__ == "__main__":
    print("\nFALHAS:", len(fails))
    for f in fails: print(" -", f)
    sys.exit(1 if fails else 0)
