# Crypto-Agile Financial Integrations — Migre por enlace. Decida com evidência.

Pitch de 9 minutos para uma banca que ainda não conhece o projeto: 10 slides com notas cronometradas e três slides de apêndice para perguntas. Os primeiros slides apresentam os participantes, seguem a boleta ilustrativa do [README do projeto](../../../README.md#fluxo-inicial) e mostram por que migrar por enlace. O slide 6 reconstrói outra ordem sintética a partir da [evidência S4-07](../evidence/s4-07-local.md#resposta-perdida-na-ativação), sem iniciar os serviços nem rodar a matriz.

[Baixar PDF 16:9, sem notas](crypto-agile-financial-integrations.pdf) (13 páginas). As fontes publicadas são links para uma revisão fixa no GitHub. O [encerramento da S4](../evidence/encerramento.md), versionado no checkout local, aparece como referência textual no PDF. As afirmações vêm dos registros versionados, não de uma nova auditoria dos dados brutos.

## Apresentar

Na raiz do repositório, com Node.js/npm e Python 3 (PowerShell):

```powershell
npm.cmd --prefix docs/sprint-4/apresentacao ci
py -m http.server 8000 --bind 127.0.0.1
```

Abra <http://127.0.0.1:8000/docs/sprint-4/apresentacao/>. Use as **setas** para navegar, **F** para tela cheia, **Esc** para visão geral e **S** para as notas do apresentador (permita pop-ups). Encerre o pitch no slide 10. No macOS/Linux, use `npm` e `python3`. Depois da instalação, os slides e as notas funcionam sem internet; sirva a partir da raiz para manter os links locais.

## Exportar

Abra <http://127.0.0.1:8000/docs/sprint-4/apresentacao/?print-pdf> no Chrome ou Edge. Na impressão, escolha **Salvar como PDF**, escala padrão, sem margens, com gráficos de plano de fundo e sem cabeçalhos/rodapés do navegador. Salve como `crypto-agile-financial-integrations.pdf` e confira 13 páginas em 16:9, sem notas.
