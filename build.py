# -*- coding: utf-8 -*-
"""Gera o pacote .nvda-addon do Network Tools.

Uso (a partir da raiz do projeto):

    python build.py                    # networkTools-<versao>.nvda-addon
    python build.py --suffix teste40   # networkTools-<versao>-teste40.nvda-addon
    python build.py --skip-checks      # pula as verificacoes (so para emergencias)

O que entra no pacote: manifest.ini e as pastas globalPlugins, networkToolsLib,
doc e locale (sem __pycache__, *.pyc nem o modelo .pot). Os arquivos vem do git
(rastreados) mais os novos ainda nao rastreados, entao nao existe lista para
esquecer de atualizar. Testes, .github, CLAUDE.md etc. ficam de fora.

Antes de empacotar, confere: (1) todo .py compila, (2) o manifest.ini tem o
essencial, (3) cada .po tem seu .mo, e (4) roda tests/test_i18n.py (catalogos
de traducao completos). Se algo falhar, nada e gerado.
"""
import argparse
import configparser
import os
import subprocess
import sys
import tempfile
import zipfile

RAIZ = os.path.dirname(os.path.abspath(__file__))
INCLUIR_ARQUIVOS = {"manifest.ini"}
INCLUIR_PASTAS = ("globalPlugins", "networkToolsLib", "doc", "locale")
IGNORAR_PARTES = {"__pycache__"}
IGNORAR_EXT = (".pyc", ".pyo", ".pot")


def _git(*args):
	try:
		r = subprocess.run(["git", *args], cwd=RAIZ, capture_output=True, text=True,
			encoding="utf-8", errors="replace")
	except OSError:
		return None
	return r.stdout.splitlines() if r.returncode == 0 else None


def _entra(caminho):
	"""True se o arquivo (caminho relativo, com /) pertence ao pacote."""
	partes = caminho.split("/")
	if IGNORAR_PARTES & set(partes) or caminho.endswith(IGNORAR_EXT):
		return False
	return caminho in INCLUIR_ARQUIVOS or partes[0] in INCLUIR_PASTAS


def lista_arquivos():
	"""(arquivos_do_pacote, nao_rastreados_que_entraram, fora_do_pacote_na_raiz)"""
	rastreados = _git("ls-files")
	novos = _git("ls-files", "--others", "--exclude-standard")
	if rastreados is None:
		# Sem git: percorre a pasta.
		rastreados, novos = [], []
		for pasta, dirs, nomes in os.walk(RAIZ):
			dirs[:] = [d for d in dirs if d not in IGNORAR_PARTES and not d.startswith(".")]
			for n in nomes:
				rastreados.append(os.path.relpath(os.path.join(pasta, n), RAIZ).replace(os.sep, "/"))
	rastreados = [c.replace("\\", "/") for c in rastreados]
	novos = [c.replace("\\", "/") for c in (novos or [])]
	dentro = sorted(c for c in set(rastreados) | set(novos) if _entra(c)
		and os.path.isfile(os.path.join(RAIZ, c)))
	so_novos = [c for c in dentro if c in set(novos)]
	usados = {c.split("/")[0] for c in dentro}
	fora = sorted({c.split("/")[0] for c in rastreados if not _entra(c)} - usados)
	return dentro, so_novos, fora


def verifica(arquivos):
	"""Devolve a lista de problemas (vazia = tudo certo)."""
	problemas = []
	for c in arquivos:
		if c.endswith(".py"):
			try:
				with open(os.path.join(RAIZ, c), "rb") as f:
					compile(f.read(), c, "exec")
			except (SyntaxError, ValueError) as e:
				problemas.append("nao compila: %s (%s)" % (c, e))
	cfg = configparser.ConfigParser()
	try:
		with open(os.path.join(RAIZ, "manifest.ini"), encoding="utf-8") as f:
			cfg.read_string("[m]\n" + f.read())
		for chave in ("name", "version", "author", "minimumNVDAVersion", "lastTestedNVDAVersion"):
			if not cfg["m"].get(chave, "").strip().strip('"'):
				problemas.append("manifest.ini sem '%s'" % chave)
	except Exception as e:
		problemas.append("manifest.ini ilegivel: %s" % e)
	conjunto = set(arquivos)
	for c in arquivos:
		if c.endswith(".po") and c[:-3] + ".mo" not in conjunto:
			problemas.append("falta o .mo de %s (gere com polib/msgfmt)" % c)
		if c.endswith(".mo") and c[:-3] + ".po" in conjunto:
			if os.path.getmtime(os.path.join(RAIZ, c)) + 1 < os.path.getmtime(os.path.join(RAIZ, c[:-3] + ".po")):
				problemas.append("%s e mais antigo que o .po: recompile" % c)
	r = subprocess.run([sys.executable, "-m", "unittest", "tests.test_i18n"], cwd=RAIZ,
		capture_output=True, text=True, encoding="utf-8", errors="replace")
	if r.returncode != 0:
		problemas.append("catalogos de traducao incompletos:\n" + (r.stdout + r.stderr)[-1500:])
	return problemas


def versao():
	with open(os.path.join(RAIZ, "manifest.ini"), encoding="utf-8") as f:
		for ln in f:
			if ln.strip().startswith("version"):
				return ln.split("=", 1)[1].strip().strip('"')
	raise SystemExit("manifest.ini sem 'version'")


def main():
	ap = argparse.ArgumentParser(description="Gera o pacote .nvda-addon")
	ap.add_argument("--suffix", help="sufixo no nome, para pacotes de teste (ex.: teste40)")
	ap.add_argument("--skip-checks", action="store_true", help="pula as verificacoes")
	args = ap.parse_args()

	arquivos, novos, fora = lista_arquivos()
	if "manifest.ini" not in arquivos:
		raise SystemExit("manifest.ini nao encontrado - rode a partir da raiz do projeto.")
	if not args.skip_checks:
		problemas = verifica(arquivos)
		if problemas:
			print("O pacote NAO foi gerado. Problemas:")
			for p in problemas:
				print(" -", p)
			raise SystemExit(1)
	nome = "networkTools-%s%s.nvda-addon" % (versao(), "-" + args.suffix if args.suffix else "")
	destino = os.path.join(RAIZ, nome)
	fd, tmp = tempfile.mkstemp(suffix=".zip", dir=RAIZ)
	os.close(fd)
	try:
		with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
			for c in arquivos:
				z.write(os.path.join(RAIZ, c), c)
		with zipfile.ZipFile(tmp) as z:
			if z.testzip() is not None:
				raise SystemExit("zip gerado esta corrompido")
		os.replace(tmp, destino)
	finally:
		if os.path.exists(tmp):
			os.remove(tmp)
	print("Gerado: %s (%d arquivos, %d KB)" % (nome, len(arquivos), os.path.getsize(destino) // 1024))
	if novos:
		print("Aviso: entraram arquivos ainda nao rastreados pelo git:", ", ".join(novos))
	print("Itens da raiz que ficaram de fora do pacote (confira se e o esperado):", ", ".join(fora))


if __name__ == "__main__":
	main()
