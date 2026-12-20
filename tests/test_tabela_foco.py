# -*- coding: utf-8 -*-
"""Desenho da tabela do resultado da captura (lido do codigo, o wx nao roda aqui).

Historico real, visto no NVDA: um campo de texto (uma ou varias linhas) NAO
serve. O NVDA fala a letra ou a linha sob o cursor depois de QUALQUER seta num
campo editavel, mesmo que o cursor nao tenha andado, e a celula saia lida duas
vezes ou virava letras. Um campo de uma linha somente leitura nem recebia o Tab
no Windows. O desenho que funciona (o mesmo do Market Tools) e:
- wx.ListCtrl em modo relatorio, UMA coluna, sem cabecalho;
- Cima/Baixo nativos; Esquerda/Direita tratadas no EVT_CHAR_HOOK do dialogo;
- a linha em foco nao e reescrita na hora (o NVDA leria de novo)."""
import ast
import os
import unittest

RAIZ = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def _fonte():
	return open(os.path.join(RAIZ, "networkToolsLib", "dialogs.py"), encoding="utf-8").read()


def _classe():
	fonte = _fonte()
	return fonte, next(n for n in ast.parse(fonte).body if isinstance(n, ast.ClassDef) and n.name == "TableResultDialog")


class TabelaDesenhoTest(unittest.TestCase):
	def test_tabela_e_lista_de_uma_coluna_sem_cabecalho(self):
		fonte, classe = _classe()
		texto = ast.get_source_segment(fonte, classe)
		self.assertIn("wx.ListCtrl(painel, style=wx.LC_REPORT | wx.LC_NO_HEADER | wx.LC_SINGLE_SEL)", texto)
		self.assertIn("lb.InsertColumn(0,", texto)

	def test_nenhum_campo_de_texto_para_a_celula(self):
		fonte, classe = _classe()
		for n in ast.walk(classe):
			if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call):
				alvo = ast.get_source_segment(fonte, n.value)
				if alvo.startswith("wx.TextCtrl(") and "TE_MULTILINE" not in alvo:
					# so o filtro (editavel) pode ser um TextCtrl de uma linha
					self.assertTrue(any(isinstance(t, ast.Name) and t.id == "filtro" for t in n.targets), alvo)

	def test_esquerda_e_direita_tratadas_no_dialogo_e_sem_setas_nativas_roubadas(self):
		fonte, classe = _classe()
		a = fonte.index("\tdef _key(self, e):", fonte.index("class TableResultDialog"))
		b = fonte.index("\ndef _falar(texto):")
		trecho = fonte[a:b]
		self.assertIn("WXK_LEFT", trecho)
		self.assertIn("WXK_RIGHT", trecho)
		for tecla in ("WXK_UP", "WXK_DOWN", "WXK_HOME", "WXK_END", "WXK_PAGEUP", "WXK_PAGEDOWN"):
			self.assertNotIn(tecla, trecho, "%s deve continuar nativa (o NVDA le a linha que ganhou o foco)" % tecla)

	def test_linha_em_foco_nao_e_reescrita_na_hora(self):
		fonte, classe = _classe()
		muda = next(n for n in classe.body if isinstance(n, ast.FunctionDef) and n.name == "_muda_coluna")
		texto = ast.get_source_segment(fonte, muda)
		self.assertIn("if i != foco:", texto)
		self.assertIn('pg["velha"] = foco', texto)
		self.assertIn("wx.CallLater(500, self._reescreve", fonte)


	def test_filtros_rapidos_ligados_ao_menu_e_ao_estado(self):
		fonte, classe = _classe()
		texto = ast.get_source_segment(fonte, classe)
		self.assertIn('"rapido": {}', texto)
		self.assertIn("tb.filtered(pg[\"filtro\"].GetValue(), pg[\"rapido\"])", texto)
		self.assertIn("self._menu_rapido(menu, pg, r, item, acoes)", texto)
		self.assertIn('"rapido": dict(p["rapido"])', texto)           # o estado volta igual depois de uma acao
		self.assertIn("AppendCheckItem", texto)                       # os ligados aparecem marcados
		self.assertIn('alvo["rapido"] = {}', texto)                   # "Ir ao pacote" nao pode ficar escondido por um filtro

	def test_lista_suspensa_do_dialogo_de_campos(self):
		fonte = _fonte()
		a = fonte.index("class FieldsDialog")
		trecho = fonte[a:fonte.index("class ", a + 10)]
		self.assertIn("wx.Choice(", trecho)
		self.assertIn("if len(campo) > 3:", trecho)

	def test_seguir_conversa_e_relatorio_no_menu(self):
		fonte, classe = _classe()
		texto = ast.get_source_segment(fonte, classe)
		self.assertIn('marcavel(_("Só a conversa desta linha"), "conv", chave)', texto)
		self.assertIn("lambda: self._seguir(pg, chave)", texto)
		self.assertIn('self._escolhe(("report", None, None))', texto)
		self.assertIn('alvo["rapido"] = {"conv": chave}', texto)


class ProtocoloListaTest(unittest.TestCase):
	def test_protocolo_da_captura_e_lista_e_nao_texto(self):
		src = open(os.path.join(RAIZ, "globalPlugins", "networkTools.py"), encoding="utf-8").read()
		self.assertIn('("proto", _("Protocolo") + ":", proto0, [("", _("Todos")), ("TCP", "TCP"), ("UDP", "UDP"), ("ICMP", "ICMP")])', src)
		self.assertNotIn("vazio = todos)\") + \":\", proto0)", src)


if __name__ == "__main__":
	unittest.main()
