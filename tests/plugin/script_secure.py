import threading
import stubs
import networkTools as NT
fails = []
def check(c, m):
    print(("OK   " if c else "FALHA"), m)
    if not c: fails.append(m)

# Tela segura: o plugin nao registra nada, nao inicia threads e nao responde a atalhos.
NT.globalVars.appArgs.secure = True
NT.su.worker_error_handler = "intacto"
NT.NVDASettingsDialog.categoryClasses = []
threads_antes = threading.active_count()
pl = NT.GlobalPlugin()
check(pl.getScript(None) is None, "tela segura: nenhum atalho responde")
check(NT.NVDASettingsDialog.categoryClasses == [], "tela segura: painel de configuracoes nao registrado")
check(NT.su.worker_error_handler == "intacto", "tela segura: handler de erro nao e trocado")
check(threading.active_count() == threads_antes, "tela segura: nenhuma thread nova")
try:
    pl.terminate()
    check(True, "tela segura: terminate nao falha")
except Exception as e:
    check(False, "tela segura: terminate falhou: %r" % e)

# Fora da tela segura continua tudo igual.
NT.globalVars.appArgs.secure = False
NT.NVDASettingsDialog.categoryClasses = []
pl2 = NT.GlobalPlugin()
check(pl2.getScript(None) == "script", "tela normal: atalhos funcionam")
check(len(NT.NVDASettingsDialog.categoryClasses) == 1, "tela normal: painel registrado")
pl2.terminate()
check(NT.NVDASettingsDialog.categoryClasses == [], "tela normal: terminate remove o painel")
import sys
sys.exit(1 if fails else 0)
