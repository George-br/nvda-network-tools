import os, sys, tempfile, threading, time, shutil
import stubs
import networkTools as NT
fails = []
def check(c, m):
    print(("OK   " if c else "FALHA"), m)
    if not c: fails.append(m)

DADOS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data")

class FakeDlg:
    ultimo_validate = None
    ultimos_campos = None
    values = {}
    ret = None
    def __init__(self, parent, title, fields, validate=None):
        FakeDlg.ultimo_validate = validate
        FakeDlg.ultimos_campos = fields
        self.values = dict(FakeDlg.values)
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def ShowModal(self): return NT.wx.ID_OK if FakeDlg.ret is None else FakeDlg.ret
NT.dlg.FieldsDialog = FakeDlg

abas_mostradas = []
class FakeTabs:
    proxima_escolha = [None]
    estados = []
    def __init__(self, parent, title, resumo, tabelas, summary_label=None, actions=(), state=None):
        abas_mostradas.append((title, [("Resumo", resumo)] + [(t.name, t) for t in tabelas]))
        self.actions = actions
        self.chosen = FakeTabs.proxima_escolha[0]
        FakeTabs.proxima_escolha[0] = None
        FakeTabs.estados.append((actions, state))
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def ShowModal(self): return NT.wx.ID_OK if self.chosen else NT.wx.ID_CLOSE
    def get_state(self): return {"tab": 2, "pages": []}
NT.dlg.TableResultDialog = FakeTabs

tmp_dest = tempfile.mkdtemp()
class FakeDir:
    def __init__(self, *a, **k): pass
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def ShowModal(self): return NT.wx.ID_OK
    def GetPath(self): return tmp_dest
NT.wx.DirDialog = FakeDir

EX = {"ip2": "", "port2": "", "mac": "", "flags": "", "vlan": "", "ether": ""}   # filtros avancados vazios
p = NT.GlobalPlugin()
backs = []; says = []; fim = threading.Event()
def back(): backs.append(1); fim.set()
p._back = back
p._back_say = lambda t: (says.append(t), fim.set())
p._say = lambda t: (says.append(t), fim.set())
p._return_menu = lambda: None
perguntas = []
resposta_confirma = [True]
p._confirm = lambda titulo, msg, padrao_nao=False: (perguntas.append((titulo, msg, padrao_nao)), resposta_confirma[0])[1]

# 1) menu e despacho em sincronia
ids = [i for i, _l in NT._CAPTURE_MENU]
check(ids == ["cap_run", "cap_view", "cap_save"], "submenu tem os 3 itens")
chamados = []
for i, nome in (("cap_run", "_cap_run"), ("cap_view", "_cap_view"), ("cap_save", "_cap_save")):
    setattr(p, nome, (lambda n: lambda: chamados.append(n))(nome))
    p._dispatch_cap(i)
check(chamados == ["_cap_run", "_cap_view", "_cap_save"], "todo item do submenu chama um metodo")
p._dispatch_cap("__invalido__")
for nome in ("_cap_run", "_cap_view", "_cap_save"):
    delattr(p, nome)
check(any(sid == "capture" for sid, _l in NT.menuitems.MAIN_MENU), "item 'capture' no menu principal")
alvo = []
p._show_cap_menu = lambda: alvo.append(1)
p._dispatch("capture")
check(alvo == [1], "menu principal abre o submenu de captura")
del p._show_cap_menu

# 2) sem pktmon
ok_pk = NT.cap.pktmon_available
NT.cap.pktmon_available = lambda: False
says.clear()
p._cap_run()
check(says and "pktmon não foi encontrado" in says[-1], "sem pktmon: avisa")
NT.cap.pktmon_available = lambda: True

# 3) validacao do dialogo
FakeDlg.ret = NT.wx.ID_CANCEL
backs.clear()
p._cap_run()
check(backs, "Escape no dialogo volta ao submenu")
v = FakeDlg.ultimo_validate
FakeDlg.ret = None
campos = {c[0]: c[2] for c in FakeDlg.ultimos_campos}
check(campos["secs"] == "15" and campos["full"] == "0", "valores padrao vem das opcoes (15 s, pacote truncado)")
ok = dict(EX, ip="", port="", proto="", secs="15", full="0")
check(v(ok) is None, "validacao: tudo vazio e valido")
check(v(dict(ok, ip="10.0.0.5", port="443", proto="tcp", full="1")) is None, "validacao: filtro completo")
check(v(dict(ok, ip="abc"))[1] == "ip", "validacao: IP ruim")
check(v(dict(ok, port="99999"))[1] == "port", "validacao: porta ruim")
check(v(dict(ok, proto="xyz"))[1] == "proto", "validacao: protocolo ruim")
check(v(dict(ok, port="53", proto="ICMP"))[1] == "port", "validacao: porta com ICMP")
check(v(dict(ok, secs="0"))[1] == "secs", "validacao: duracao 0")
check(v(dict(ok, secs="61"))[1] == "secs", "validacao: duracao acima do maximo")
check(v(dict(ok, full="2"))[1] == "full", "validacao: pacote completo so 0 ou 1")

# 4) captura de verdade com o script falso
scripts = []
modo = {"retorno": None, "espera_stop": False, "fixture": "pktmon_curl443.txt"}
def fake_ps(corpo, timeout=60, admin=False, nome=""):
    scripts.append((corpo, timeout, admin, nome))
    pasta = corpo.split("$d = '")[1].split("'")[0]
    if modo["retorno"] is not None:
        return modo["retorno"]
    open(os.path.join(pasta, "ready"), "w").close()
    if modo["espera_stop"]:
        for _i in range(100):
            if os.path.exists(os.path.join(pasta, "stop")): break
            time.sleep(0.05)
    else:
        time.sleep(0.5)
    shutil.copyfile(os.path.join(DADOS, modo["fixture"]), os.path.join(pasta, "c.txt"))
    for n in ("c.etl", "c.pcapng", "d.pcapng"):
        open(os.path.join(pasta, n), "wb").write(b"x" * 10)
    return 0, ""
NT.su.run_ps_script = fake_ps

FakeDlg.values = {**EX, "ip": "10.0.0.57", "port": "443", "proto": "tcp", "secs": "6", "full": "0"}
fim.clear(); backs.clear(); says.clear(); abas_mostradas.clear(); perguntas.clear()
p._cap_run()
check(fim.wait(20), "captura terminou")
check(len(perguntas) >= 1 and perguntas[0][2] is True and "dados sensíveis" in perguntas[0][1], "confirma antes de capturar, com Nao como padrao")
check(scripts and scripts[0][2] is True, "o script e pedido COM administrador")
check(scripts and "'filter' 'add' 'nt_captura' '-i' '10.0.0.57' '-t' 'TCP' '-p' '443'" in scripts[0][0], "o filtro digitado entra no script")
check(scripts and "--pkt-size 128" in scripts[0][0], "pacote truncado por padrao")
check(abas_mostradas and [r for r, _t in abas_mostradas[0][1]] == ["Resumo", "Ocorrências", "Conversas", "DNS", "Pings", "Pacotes", "Estatísticas"], "mostra o resumo e as 6 tabelas")
check("5 pacotes distintos" in abas_mostradas[0][1][0][1], "resumo com os numeros certos")
check(any("Salvar os arquivos" in q[1] for q in perguntas), "pergunta se quer salvar")
check(any("Capturando" in m for m in stubs.msgs), "falou que comecou a capturar")
check(p._cap_res is not None and p._cap_res.has_files() and p._cap_prog is None, "guarda a captura e libera a proxima")
check(p._cap_ultimo == ("10.0.0.57", "443", "tcp"), "lembra o ultimo filtro")
check(p._cap_ultimo_ex == EX, "lembra os filtros avancados (vazios)")
res1 = p._cap_res

# salvar a ultima
fim.clear(); says.clear()
p._cap_save()
check(fim.wait(10) and says and "Arquivos salvos em" in says[-1], "salvar: avisa onde salvou")
check(len(os.listdir(tmp_dest)) == 6, "salvar: 3 arquivos, e de novo sem sobrescrever (6)")

# ver o resumo
abas_mostradas.clear(); backs.clear(); perguntas.clear()
p._cap_view()
check(abas_mostradas and backs and not perguntas, "ver resumo: mostra as abas sem perguntar de novo")

# filtros avancados chegam ao script do pktmon
confirma_antes = p._confirm
p._confirm = lambda t, m, padrao_nao=False: "dados sensíveis" in m
scripts.clear(); fim.clear(); backs.clear()
FakeDlg.values = {"ip": "10.0.0.57", "ip2": "10.0.0.1", "port": "", "port2": "", "proto": "", "flags": "SYN", "mac": "aa:bb:cc:dd:ee:ff",
    "vlan": "12", "ether": "IPv4", "secs": "6", "full": "0"}
p._cap_run()
check(fim.wait(20), "captura com filtros avancados terminou")
check(scripts and "'-m' 'AA-BB-CC-DD-EE-FF' '-v' '12' '-d' 'IPv4' '-i' '10.0.0.57' '10.0.0.1' '-t' 'TCP' 'SYN'" in scripts[0][0], "filtros avancados entram no script")
check(p._cap_ultimo_ex["mac"] == "aa:bb:cc:dd:ee:ff" and p._cap_ultimo_ex["flags"] == "SYN", "lembra os filtros avancados digitados")
time.sleep(0.5); p._confirm = confirma_antes

# 5) pacote completo vai no script
FakeDlg.values = {**EX, "ip": "", "port": "", "proto": "", "secs": "5", "full": "1"}
fim.clear(); scripts.clear(); resposta_confirma[0] = False
p._cap_run()
check(fim.wait(5), "recusar a confirmacao volta ao menu")
check(not scripts, "recusar a confirmacao nao roda nada")
resposta_confirma[0] = True
fim.clear(); abas_mostradas.clear(); perguntas.clear()
modo["fixture"] = "pktmon_dns_ptr.txt"
p._cap_run()
check(fim.wait(20), "segunda captura terminou")
check("--pkt-size 0" in scripts[0][0] and "'filter' 'add'" not in scripts[0][0], "pacote completo e sem filtro")
check(p._cap_res is not res1 and res1.workdir is None, "a captura anterior e apagada ao chegar a nova")
res2 = p._cap_res

# 6) erros
casos = [((None, "Pedido de Administrador cancelado."), "Administrador"), ((11, "x"), "não conseguiu iniciar"),
    ((12, "x"), "recusou o filtro"), ((0, ""), "não gerou")]
for retorno, trecho in casos:
    modo["retorno"] = retorno if retorno[0] != 0 else None
    if retorno[0] == 0:
        NT.su.run_ps_script = lambda corpo, timeout=60, admin=False, nome="": (0, "")
    else:
        NT.su.run_ps_script = fake_ps
    fim.clear(); says.clear(); abas_mostradas.clear()
    p._cap_run()
    check(fim.wait(15) and says and trecho in says[-1], "erro %r: %s" % (retorno[0], trecho))
    check(not abas_mostradas and p._cap_res is res2, "erro nao apaga a captura anterior")
    check(p._cap_prog is None, "erro libera a captura")
modo["retorno"] = None
NT.su.run_ps_script = fake_ps

# 7) Escape cancela e ainda analisa
modo["espera_stop"] = True
modo["fixture"] = "pktmon_curl443.txt"
FakeDlg.values = {**EX, "ip": "", "port": "", "proto": "", "secs": "30", "full": "0"}
fim.clear(); abas_mostradas.clear(); stubs.msgs.clear(); resposta_confirma[0] = True
t0 = time.monotonic()
threading.Thread(target=p._cap_run, daemon=True).start()
for _i in range(100):
    if any("Capturando" in m for m in stubs.msgs) and p._cap_prog is not None: break
    time.sleep(0.1)
check(p._cap_prog is not None, "captura em andamento")
# segunda captura enquanto uma roda
says.clear(); p._cap_run()
check(says and "Já há uma captura" in says[-1], "nao deixa duas capturas ao mesmo tempo")
fim.clear(); abas_mostradas.clear()
p._cap_prog.cancel()
check(fim.wait(15), "cancelar encerra")
check(time.monotonic() - t0 < 12, "cancelar nao espera os 30 s")
check(abas_mostradas and "interrompida antes do tempo" in abas_mostradas[-1][1][0][1], "avisa que foi interrompida")
modo["espera_stop"] = False

# 7b) erro inesperado na analise: avisa o motivo e deixa salvar
veja = NT.cap.analyze_file
def quebra(*a, **k): raise ValueError("boom")
NT.cap.analyze_file = quebra
fim.clear(); says.clear(); abas_mostradas.clear(); modo["espera_stop"] = False
p._cap_run()
check(fim.wait(15) and says and "erro ao analisar" in says[-1] and "ValueError: boom" in says[-1], "erro interno: fala o motivo")
check(not abas_mostradas and p._cap_res is not None and p._cap_res.has_files(), "erro interno: guarda os arquivos para salvar")
NT.cap.analyze_file = veja
fim.clear(); abas_mostradas.clear(); perguntas.clear(); resposta_confirma[0] = False
FakeDlg.values = {**EX, "ip": "", "port": "", "proto": "", "secs": "5", "full": "0"}
resposta_confirma[0] = True
# confirma so a captura (a pergunta de salvar tambem usa _confirm: responde nao)
p._confirm = lambda t, m, padrao_nao=False: "dados sensíveis" in m
p._cap_run()
check(fim.wait(20) and p._cap_res is not None and p._cap_res.analysis is not None, "depois do erro interno uma captura normal funciona")

# 8) terminate cancela e apaga
# 8) acoes do menu da tabela (tecla Aplicacao)
chamadas = []
p._ping_run = lambda ip, n, porta=None: chamadas.append(("ping", ip, porta))
p._whois_run = lambda ip: chamadas.append(("whois", ip))
p._tracert_run = lambda ip, h, flag=None: chamadas.append(("tracert", ip))
salvou = []
p._cap_save_dialog = lambda r: salvou.append(r)
relatorio = []
p._cap_report_dialog = lambda r: relatorio.append(r)
p._show_cap_menu = lambda: chamadas.append("menu_cap")
resX = p._cap_res
abas_mostradas.clear(); FakeTabs.estados.clear()
FakeTabs.proxima_escolha[0] = ("ping", "1.1.1.1", None)
p._cap_mostra(resX, False)
check(FakeTabs.estados and set(FakeTabs.estados[0][0]) == {"orgs", "report", "ping", "port", "whois", "tracert", "save"}, "menu oferece donos dos IPs, relatorio, ping, porta, whois, rota e salvar")
check(chamadas == [("ping", "1.1.1.1", None)], "acao de ping do menu chama o ping do complemento")
abas_mostradas.clear(); FakeTabs.estados.clear()
p._return_menu()
check(abas_mostradas and FakeTabs.estados[0][1] == {"tab": 2, "pages": []}, "ao voltar da acao, reabre os resultados no mesmo lugar")
chamadas.clear()
for escolha, esperado in ((("port", "8.8.8.8", 443), ("ping", "8.8.8.8", 443)), (("whois", "9.9.9.9", None), ("whois", "9.9.9.9")), (("tracert", "1.0.0.1", None), ("tracert", "1.0.0.1"))):
    chamadas.clear(); FakeTabs.proxima_escolha[0] = escolha
    p._cap_mostra(resX, False)
    check(chamadas == [esperado], "acao %s do menu" % escolha[0])
FakeTabs.proxima_escolha[0] = ("save", None, None)
p._cap_mostra(resX, False)
check(salvou == [resX], "salvar a captura pelo menu da tabela")
FakeTabs.proxima_escolha[0] = ("report", None, None)
p._cap_mostra(resX, False)
check(relatorio == [resX], "salvar o relatorio pelo menu da tabela")
# donos dos IPs (consulta na internet, so a pedido e com confirmacao)
import json, types
p._confirm = lambda titulo, msg, padrao_nao=False: (perguntas.append((titulo, msg, padrao_nao)), resposta_confirma[0])[1]
chamadas_http = []
def fake_http(url, timeout=10):
    ip = url.split("ipwho.is/")[1].split("?")[0]
    chamadas_http.append(ip)
    if ip.startswith("8."):
        return True, json.dumps({"success": True, "ip": ip, "connection": {"org": "Google LLC", "isp": "Google", "asn": 15169}})
    return True, json.dumps({"success": True, "ip": ip, "connection": {"org": "Amazon.com, Inc.", "isp": "Amazon", "asn": 16509}})
NT.su.http = fake_http
resY = types.SimpleNamespace(analysis=types.SimpleNamespace(hosts={"3.1.1.1": [5, 900], "10.0.0.5": [9, 9000], "8.8.8.8": [2, 50]}), orgs=None)
perguntas.clear(); says.clear(); fim.clear(); resposta_confirma[0] = False; backs.clear()
p._cap_orgs(resY)
check(len(perguntas) == 1 and "ipwho.is" in perguntas[0][1] and perguntas[0][2] is True, "pergunta antes de enviar IPs, com Nao como padrao")
check(chamadas_http == [] and resY.orgs is None and backs, "sem confirmar, nada e consultado")
resposta_confirma[0] = True; fim.clear(); says.clear()
p._cap_orgs(resY)
fim.wait(5)
check(chamadas_http == ["3.1.1.1", "8.8.8.8"], "consulta so os IPs publicos, do maior para o menor trafego")
check(resY.orgs == {"3.1.1.1": "Amazon.com, Inc.", "8.8.8.8": "Google LLC"}, "guarda o dono de cada IP")
check(says and "2 de 2" in says[-1], "diz quantos donos foram identificados")
# sem enderecos publicos: avisa e nao pergunta
resZ = types.SimpleNamespace(analysis=types.SimpleNamespace(hosts={"10.0.0.5": [1, 1]}), orgs=None)
perguntas.clear(); says.clear(); fim.clear()
p._cap_orgs(resZ)
check(not perguntas and says and "endereços públicos" in says[-1], "sem IP publico: avisa sem perguntar")
# falhas seguidas: nao insiste
def http_ruim(url, timeout=10):
    chamadas_http.append(url)
    return False, "sem rede"
NT.su.http = http_ruim
chamadas_http.clear(); resW = types.SimpleNamespace(analysis=types.SimpleNamespace(hosts={"3.1.1.%d" % i: [1, 10 - i] for i in range(1, 9)}), orgs=None)
fim.clear(); says.clear(); p._cap_orgs(resW); fim.wait(5)
check(len(chamadas_http) == 3 and resW.orgs is None and "Não foi possível" in says[-1], "apos 3 falhas seguidas para de consultar")
# depois de identificar, o menu nao oferece de novo
resY.analysis = resX.analysis; resY.has_files = lambda: False; resY.elapsed = 1; resY.params = {"secs": 1}; resY.cancelled = False; resY.owners = None
FakeTabs.estados.clear(); NT.su.http = fake_http
p._cap_mostra(resY, False)
check("orgs" not in FakeTabs.estados[0][0], "ja identificado: o menu nao oferece de novo")
# fechar de vez devolve o Escape ao submenu da captura
chamadas.clear(); p._return_menu = lambda: chamadas.append("outro")
p._cap_mostra(resX, False)
check(p._return_menu == p._show_cap_menu, "fechar os resultados volta ao submenu da captura")
# itens ocultos nas Configuracoes nao entram no menu da tabela
NT.config.conf["networkTools"]["hiddenMenus"] = ["whois", "ping"]
FakeTabs.estados.clear()
p._cap_mostra(resX, False)
check(set(FakeTabs.estados[0][0]) == {"orgs", "report", "tracert", "save"}, "itens ocultos nao entram no menu da tabela")
NT.config.conf["networkTools"]["hiddenMenus"] = []
del p._show_cap_menu

res3 = p._cap_res
pasta3 = res3.workdir
p.terminate()
check(p._cap_res is None and not os.path.exists(pasta3), "terminate apaga a captura guardada")

# 9) nada guardado: ver e salvar avisam
p4 = NT.GlobalPlugin(); p4._back_say = lambda t: says.append(t); p4._back = lambda: None
says.clear(); p4._cap_view(); p4._cap_save()
check(len(says) == 2 and all("Nenhuma captura" in t for t in says), "sem captura: ver e salvar avisam")

# 10) opcoes do painel entram no servidor/teste da rede local
NT.config.conf["networkTools"]["lanPort"] = 6000
p5 = NT.GlobalPlugin(); p5._back = lambda: None; p5._show_info = lambda *a, **k: None; p5._confirm = lambda *a, **k: False
FakeDlg.ret = NT.wx.ID_CANCEL
p5._lan_server()
check({c[0]: c[2] for c in FakeDlg.ultimos_campos}["port"] == "6000", "porta padrao do servidor vem das opcoes")
p5._lan_test()
check({c[0]: c[2] for c in FakeDlg.ultimos_campos}["port"] == "6000", "porta padrao do teste vem das opcoes")
FakeDlg.ret = None
NT.config.conf["networkTools"]["lanFirewallOffer"] = False
perg = []
p5._confirm = lambda *a, **k: (perg.append(1), True)[1]
FakeDlg.values = {"allow": "", "port": "0"}
p5._lan_server()
check(not perg, "com a opcao desligada o servidor nao pergunta do firewall")
p5._lan_server_stop()

shutil.rmtree(tmp_dest, ignore_errors=True)
print("falhas:", fails)
sys.exit(1 if fails else 0)
