# Contributing to Network Tools / Como contribuir

[English](#english) | [Português (Brasil)](#portugues)

<a id="english"></a>
## English

Thank you for wanting to help. You do not need to be a programmer: most of what this project needs is testing, feedback and translation review. Everything below can be done with a keyboard and a screen reader.

### Ways to help

1. **Use it and tell me what happened.** Real-world feedback is the most valuable thing. Rate the add-on in the NVDA Add-on Store, or write what worked and what did not.
2. **Report a bug.** Open an Issue and choose "Bug report". The more of the details below you include, the faster it can be fixed.
3. **Suggest an idea.** Open an Issue and choose "Feature idea". Describe the situation you were in, not only the feature you imagine.
4. **Review or add a translation.** See the next section.
5. **Spread the word.** Tell colleagues, groups and communities of blind IT technicians and administrators.
6. **Improve the documentation.** The guides are in `doc/en/readme.html` and `doc/pt_BR/readme.html`. A correction as plain text in an Issue is enough.

### How to report a bug well

Please include:

- The add-on version (NVDA menu, Tools, Manage add-ons) and the NVDA version.
- The Windows version and its display language (it affects how command output is parsed).
- Which menu item you used and what you expected to happen.
- What NVDA actually said or showed. Copy the text if you can (most result windows have a Copy button).
- If something failed: the NVDA log. Press NVDA+F1 right after the problem to open the log viewer, or use NVDA menu, Tools, View log. Paste only the relevant lines, around the error.
- The add-on's Command Log (in its main menu) shows which commands ran and can help a lot.

Before sending, remove anything private: Wi-Fi passwords, public IP addresses, computer names, or MAC addresses you do not want to share.

### Translations

The add-on's interface exists in English, Spanish, French, Italian, German, Russian and Simplified Chinese. Portuguese (Brazil) is the source language: its text lives directly in the code, so it has no `.po` file.

**To correct or improve an existing translation**

1. Download `locale/<language>/LC_MESSAGES/nvda.po` (for example `locale/de/LC_MESSAGES/nvda.po`).
2. Open it in a translation editor such as [Poedit](https://poedit.net/), or in any text editor. Each entry has a `msgid` (the Portuguese source) and a `msgstr` (the translation).
3. Change only the `msgstr` lines. Keep placeholders such as `{n}`, `{ip}` or `{rede}` exactly as they are, even though they are in Portuguese. They are replaced by the add-on while it runs, so they must not be translated or removed.
4. Send the file by opening a Pull Request, or attach it to an Issue titled "Translation: <language>". You do not need to generate the `nvda.mo` file; the maintainer does that.

**To add a new language**

Open an Issue titled "New translation: <language>". The template file `locale/networkTools.pot` has every string; copy it to `locale/<code>/LC_MESSAGES/nvda.po` (for example `locale/pl/LC_MESSAGES/nvda.po`), fill in the translations and the header, and send it as above. The maintainer will register the language and add the add-on's `manifest.ini` summary for it.

**Tips for translators**

- Short menu labels should stay short: a screen reader reads each of them aloud.
- Keep the same wording across the add-on for the same concept (for example, always the same word for "gateway" or "scan"). The existing catalog is the reference.
- Keep access keys (`&` before a letter, as in `&Confirm`), and do not repeat the same letter in the same dialog.
- Native-speaker review of German, Russian and Simplified Chinese is especially welcome.

### Code contributions

Small, focused changes are easiest to review. A few rules the project follows:

- Open an Issue first for anything larger than a small fix, so we can agree on the approach.
- Every `.py` module that uses `_()` must call `addonHandler.initTranslation()` at its top.
- Any new or changed user-visible string needs a translation in all seven catalogs.
- The entry file `globalPlugins/networkTools.py` must stay a flat module; the logic lives in `networkToolsLib/`.
- Run the checks before sending: `python -m unittest discover -s tests`. To build the package yourself, run `python build.py` (it runs the checks first; use `--suffix name` for a test build). They run outside NVDA with stubs and check, among other things, that the translation catalogs are complete.
- Actions that change the system must require Administrator permission and must never run without the user choosing them.
- Never disable TLS certificate verification, and never commit keys, passwords or personal data.

The project is licensed under the GNU General Public License v2. By contributing you agree your work is distributed under the same license.

### Contact

Preferably through GitHub Issues. You can also write to guilhermeirm21@gmail.com.

---

<a id="portugues"></a>
## Português (Brasil)

Obrigado por querer ajudar. Você não precisa saber programar: o que mais falta no projeto é teste, retorno de uso e revisão de traduções. Tudo abaixo pode ser feito só com teclado e leitor de tela.

### Formas de ajudar

1. **Use e conte o que aconteceu.** O retorno de uso real é o que mais vale. Avalie o complemento na Loja de Complementos do NVDA ou escreva o que funcionou e o que não funcionou.
2. **Relate um erro.** Abra uma Issue e escolha "Relato de erro". Quanto mais dos detalhes abaixo você incluir, mais rápido ele pode ser corrigido.
3. **Sugira uma ideia.** Abra uma Issue e escolha "Ideia de funcionalidade". Descreva a situação em que você estava, não só a função que imagina.
4. **Revise ou adicione uma tradução.** Veja a próxima seção.
5. **Divulgue.** Fale com colegas, grupos e comunidades de técnicos e administradores de TI cegos.
6. **Melhore a documentação.** Os guias ficam em `doc/pt_BR/readme.html` e `doc/en/readme.html`. Uma correção escrita em texto simples numa Issue já basta.

### Como relatar bem um erro

Inclua:

- A versão do complemento (menu do NVDA, Ferramentas, Gerenciar complementos) e a do NVDA.
- A versão do Windows e o idioma dele (isso afeta como a saída dos comandos é interpretada).
- Qual item de menu você usou e o que esperava que acontecesse.
- O que o NVDA realmente falou ou mostrou. Copie o texto se puder (a maioria das janelas de resultado tem um botão Copiar).
- Se algo falhou, o log do NVDA. Pressione NVDA+F1 logo depois do problema para abrir o visualizador de log, ou use o menu do NVDA, Ferramentas, Ver log. Cole só as linhas relevantes, perto do erro.
- O Log de Comandos do complemento (no menu principal) mostra quais comandos rodaram e ajuda muito.

Antes de enviar, remova o que for privado: senhas de Wi-Fi, IP público, nomes de computador ou endereços MAC que você não queira divulgar.

### Traduções

A interface do complemento existe em inglês, espanhol, francês, italiano, alemão, russo e chinês simplificado. O português (Brasil) é o idioma de origem: o texto fica direto no código, por isso não tem arquivo `.po`.

**Para corrigir ou melhorar uma tradução existente**

1. Baixe `locale/<idioma>/LC_MESSAGES/nvda.po` (por exemplo `locale/de/LC_MESSAGES/nvda.po`).
2. Abra num editor de tradução, como o [Poedit](https://poedit.net/), ou em qualquer editor de texto. Cada entrada tem um `msgid` (o texto de origem em português) e um `msgstr` (a tradução).
3. Mude só as linhas `msgstr`. Mantenha exatamente como estão os marcadores como `{n}`, `{ip}` ou `{rede}`, mesmo sendo em português. O complemento os substitui durante o uso, então eles não podem ser traduzidos nem removidos.
4. Envie o arquivo abrindo um Pull Request, ou anexe a uma Issue com o título "Tradução: <idioma>". Você não precisa gerar o arquivo `nvda.mo`; o mantenedor faz isso.

**Para adicionar um idioma novo**

Abra uma Issue com o título "Nova tradução: <idioma>". O arquivo modelo `locale/networkTools.pot` tem todos os textos; copie-o para `locale/<código>/LC_MESSAGES/nvda.po` (por exemplo `locale/pl/LC_MESSAGES/nvda.po`), preencha as traduções e o cabeçalho e envie como acima. O mantenedor registra o idioma e adiciona o resumo do `manifest.ini` para ele.

**Dicas para quem traduz**

- Rótulos curtos de menu devem continuar curtos: o leitor de tela lê cada um em voz alta.
- Use a mesma palavra para o mesmo conceito em todo o complemento (por exemplo, sempre o mesmo termo para "gateway" ou "varredura"). O catálogo existente é a referência.
- Mantenha as teclas de acesso (`&` antes de uma letra, como em `&Confirmar`) e não repita a mesma letra no mesmo diálogo.
- A revisão por falantes nativos de alemão, russo e chinês simplificado é especialmente bem-vinda.

### Contribuições de código

Mudanças pequenas e focadas são mais fáceis de revisar. Algumas regras do projeto:

- Abra uma Issue antes de qualquer coisa maior que uma correção pequena, para combinarmos a abordagem.
- Todo módulo `.py` que usa `_()` deve chamar `addonHandler.initTranslation()` no topo.
- Todo texto novo ou alterado que o usuário vê precisa de tradução nos sete catálogos.
- O arquivo de entrada `globalPlugins/networkTools.py` deve continuar sendo um módulo único e plano; a lógica fica em `networkToolsLib/`.
- Rode as verificações antes de enviar: `python -m unittest discover -s tests`. Para gerar o pacote, rode `python build.py` (ele faz as verificações antes; use `--suffix nome` para um pacote de teste). Elas rodam fora do NVDA, com simuladores, e conferem, entre outras coisas, se os catálogos de tradução estão completos.
- Ações que alteram o sistema devem exigir permissão de Administrador e nunca rodar sem o usuário escolher.
- Nunca desative a verificação de certificado TLS e nunca envie chaves, senhas ou dados pessoais.

O projeto usa a licença GNU General Public License v2. Ao contribuir, você concorda que seu trabalho seja distribuído sob a mesma licença.

### Contato

De preferência pelas Issues do GitHub. Você também pode escrever para guilhermeirm21@gmail.com.
