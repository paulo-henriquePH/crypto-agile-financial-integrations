# Crypto-Agile Financial Integrations — Apresentação para a banca

Apresentação de 9 minutos: 10 slides principais e cinco apêndices técnicos. O slide 6 reconstrói um caso sintético a partir da [evidência S4-07](../evidence/s4-07-local.md#resposta-perdida-na-ativação), sem depender de demonstração ao vivo.

[Baixar PDF 16:9, sem notas](crypto-agile-financial-integrations.pdf) (15 páginas). As fontes publicadas são links para uma revisão fixa no GitHub. O [encerramento da S4](../evidence/encerramento.md), versionado no checkout local, aparece como referência textual no PDF. As afirmações vêm dos registros versionados, não de uma nova auditoria dos dados brutos.

O [arquivo editável](index.html) contém os diagramas em HTML/SVG e as notas cronometradas nos blocos `aside.notes`; a [folha de estilos](slides.css) define a grade, a paleta e a fonte Inter.

## Apresentar

Na raiz do repositório, com Node.js/npm e Python 3 (PowerShell):

```powershell
npm.cmd --prefix docs/sprint-4/apresentacao ci
py -m http.server 8000 --bind 127.0.0.1
```

Abra <http://127.0.0.1:8000/docs/sprint-4/apresentacao/>. Use as **setas** para navegar, **F** para tela cheia, **Esc** para visão geral e **S** para as notas do apresentador (permita pop-ups). Encerre o pitch no slide 10. No macOS/Linux, use `npm` e `python3`. Depois da instalação, os slides e as notas funcionam sem internet; sirva a partir da raiz para manter os links locais.

## Exportar

Abra <http://127.0.0.1:8000/docs/sprint-4/apresentacao/?print-pdf> no Chrome ou Edge. Na impressão, escolha **Salvar como PDF**, escala padrão, sem margens, com gráficos de plano de fundo e sem cabeçalhos/rodapés do navegador. Salve como `crypto-agile-financial-integrations.pdf` e confira 15 páginas em 16:9, sem notas.
