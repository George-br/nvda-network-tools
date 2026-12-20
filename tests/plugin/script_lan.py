import os, sys, tempfile, threading, time, shutil
import stubs
import networkTools as NT
fails = []
def check(c, m):
    print(("OK   " if c else "FALHA"), m)
    if not c: fails.append(m)

class FakeDlg:
    """Dialogo de campos falso: devolve `values` e guarda o validate recebido."""
    ultimo_validate = None
    values = {}
    ret = None
    def __init__(self, parent, title, fields, validate=None):
        FakeDlg.ultimo_validate = validate
        self.values = dict(FakeDlg.values)
        self.fields = fields
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def ShowModal(self): return NT.wx.ID_OK if FakeDlg.ret is None else FakeDlg.ret
NT.dlg.FieldsDialog = FakeDlg

p = NT.GlobalPlugin()
backs = []; says = []; infos = []; evt = threading.Event()
p._back = lambda: backs.append(1)
p._back_say = lambda t: says.append(t)
p._say = lambda t: (says.append(t), evt.set())
def show_info(t, txt, tabs=None):
    infos.append((t, txt)); evt.set()
p._show_info = show_info
p._confirm = lambda *a, **k: False
p._return_menu = lambda: None

# 1) menu e despacho em sincronia
ids = [i for i, _l in NT._LANSPEED_MENU]
check(ids == ["lan_test", "lan_server", "lan_save"], "submenu tem os 3 itens")
chamados = []
for i in ids:
    nome = {"lan_test": "_lan_test", "lan_server": "_lan_server", "lan_save": "_lan_save_script"}[i]
    setattr(p, nome, (lambda n: lambda: chamados.append(n))(nome))
    p._dispatch_lan(i)
check(len(chamados) == 3, "todo item do submenu chama um metodo")
p._dispatch_lan("__invalido__")
check("lan_speed" in NT.menuitems.__dict__["MAIN_MENU"].__str__(), "item no menu principal")
del p._lan_test, p._lan_server, p._lan_save_script

# 2) validacao do teste
FakeDlg.ret = NT.wx.ID_CANCEL
p._lan_test()
v = FakeDlg.ultimo_validate
FakeDlg.ret = None
ok = {"host": "192.168.1.20", "port": "5731", "code": "1234 5678"}
check(v(ok) is None, "validacao: dados certos")
check(v(dict(ok, host="8.8.8.8"))[1] == "host", "validacao: IP publico recusado")
check(v(dict(ok, host="nome.exemplo"))[1] == "host", "validacao: nome nao e IP")
check(v(dict(ok, port="0"))[1] == "port", "validacao: porta 0")
check(v(dict(ok, port="99999"))[1] == "port", "validacao: porta grande")
check(v(dict(ok, code="1234"))[1] == "code", "validacao: codigo curto")
check(v(dict(ok, code="١٢٣٤٥٦٧٨"))[1] == "code", "validacao: digitos nao ASCII")

# 3) servidor de verdade em loopback + teste completo
FakeDlg.values = {"allow": "", "port": "0"}
p._lan_server()
srv = p._lan_srv
check(srv is not None and srv.running, "servidor ligou")
check(any("Código" in t or lan_code for t, lan_code in [(infos[-1][1], srv.token[:4] + " " + srv.token[4:])] if lan_code in infos[-1][1] or "Código" in t), "codigo aparece no resultado")
FakeDlg.values = {"host": "127.0.0.1", "port": str(srv.port), "code": srv.token[:4] + " " + srv.token[4:]}
NT.lan.DEFAULT_SECS = 1
infos.clear(); evt.clear()
secs_orig = NT.lan.DEFAULT_SECS
p._lan_test()
check(evt.wait(60), "teste terminou")
txt = infos[-1][1] if infos else ""
check("Download" in txt and "Upload" in txt and "Mbps" in txt, "resultado mostra download e upload: " + txt.replace("\n", " | ")[:120])
check(p._lan_ultimo == ("127.0.0.1", srv.port), "lembra IP e porta usados")

# codigo errado -> mensagem de auth e servidor continua
FakeDlg.values = {"host": "127.0.0.1", "port": str(srv.port), "code": "00000000"}
says.clear(); evt.clear()
p._lan_test()
check(evt.wait(30), "teste com codigo errado terminou")
check(says and "código" in says[-1].lower(), "codigo errado: mensagem de codigo recusado")
check(srv.running, "um codigo errado nao derruba o servidor")

# desligar pelo menu
says.clear()
p._lan_server()
check(p._lan_srv is None and not srv.running, "desligar pelo menu para o servidor")
check(says and "desligado" in says[-1], "fala que desligou")

# porta ocupada
import socket
ocupa = socket.socket(); ocupa.bind(("0.0.0.0", 0)); ocupa.listen(1)
FakeDlg.values = {"allow": "", "port": str(ocupa.getsockname()[1])}
says.clear()
p._lan_server()
ocupa.close()
check(p._lan_srv is None and says and "Não foi possível" in says[-1], "porta ocupada: avisa e nao deixa servidor pendurado")

# regra de firewall temporaria: criada ao ligar, removida ao desligar
criadas = []; apagadas = []; reg = []
NT.fw.add_custom_rule = lambda nome, d, a, **k: (criadas.append((nome, d, a, k)), (0, "", nome))[1]
NT.fw.delete_rule = lambda nome, d=None: (apagadas.append((nome, d)), (0, ""))[1]
p._fw_registra = lambda n, d, c: reg.append((n, d, c))
p._confirm = lambda *a, **k: True
FakeDlg.values = {"allow": "192.168.1.50", "port": "0"}
infos.clear(); evt.clear()
p._lan_server()
check(evt.wait(10), "servidor com regra mostrou o resultado")
check(len(criadas) == 1 and criadas[0][1] == "in" and criadas[0][2] == "allow", "regra de entrada e permitir")
check(criadas[0][3].get("ip_remoto") == "192.168.1.50" and criadas[0][3].get("protocolo") == "TCP", "regra restrita ao IP autorizado, so TCP")
check(p._lan_regra is not None and reg and reg[0][2] is True, "regra registrada como propria")
p._lan_server()
for _i in range(50):
    if apagadas: break
    time.sleep(0.1)
check(len(apagadas) == 1 and p._lan_regra is None, "desligar remove a regra")
# sem IP autorizado: limita a sub-rede local, nunca "qualquer"
FakeDlg.values = {"allow": "", "port": "0"}
infos.clear(); evt.clear(); criadas.clear()
p._lan_server()
check(evt.wait(10) and criadas[0][3].get("ip_remoto") == "LocalSubnet", "sem IP autorizado a regra e so da sub-rede local")
p._lan_srv.stop("idle")
apagadas.clear()
FakeDlg.values = {"allow": "", "port": "0"}
infos.clear(); evt.clear()
p._lan_server()   # servidor anterior parou sozinho: a regra velha e apagada
for _i in range(50):
    if apagadas: break
    time.sleep(0.1)
check(len(apagadas) == 1, "regra de um servidor que parou sozinho e apagada ao religar")
p._lan_server_stop()
p._confirm = lambda *a, **k: False

# terminate para o servidor
FakeDlg.values = {"allow": "", "port": "0"}
p._lan_server()
srv2 = p._lan_srv
check(srv2 is not None and srv2.running, "religou")
p.terminate()
check(not srv2.running and p._lan_srv is None, "terminate() desliga o servidor")

# validacao do servidor
FakeDlg.values = {"allow": "", "port": "0"}
p2 = NT.GlobalPlugin(); p2._back = lambda: None; p2._show_info = show_info; p2._confirm = lambda *a, **k: False
FakeDlg.ret = NT.wx.ID_CANCEL
p2._lan_server()
v = FakeDlg.ultimo_validate; FakeDlg.ret = None
check(v({"allow": "", "port": "5731"}) is None, "servidor: sem IP autorizado e valido")
check(v({"allow": "192.168.0.9", "port": "5731"}) is None, "servidor: IP local autorizado")
check(v({"allow": "8.8.8.8", "port": "5731"})[1] == "allow", "servidor: IP publico recusado")
check(v({"allow": "xyz", "port": "5731"})[1] == "allow", "servidor: texto nao e IP")
check(v({"allow": "", "port": "abc"})[1] == "port", "servidor: porta invalida")

# 4) salvar script
tmp = tempfile.mkdtemp()
class FakeDir:
    def __init__(self, *a, **k): pass
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def ShowModal(self): return NT.wx.ID_OK
    def GetPath(self): return tmp
NT.wx.DirDialog = FakeDir
shown = []
p2._show = lambda t, txt: shown.append(txt)
p2._lan_save_script()
dest = os.path.join(tmp, "nt_speed_server.py")
check(os.path.isfile(dest) and os.path.getsize(dest) > 1000, "script salvo")
import filecmp
check(filecmp.cmp(dest, NT.lan.__file__, shallow=False), "script salvo e identico ao do complemento")
check(shown and "nt_speed_server.py serve" in shown[0], "instrucoes mostram o comando")
shutil.rmtree(tmp, ignore_errors=True)

print("falhas:", fails)
sys.exit(1 if fails else 0)
