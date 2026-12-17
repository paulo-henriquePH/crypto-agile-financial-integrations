# Apresentação oficial — Crypto-Agile Financial Integrations

Apresentação com uma capa, 11 slides principais, um divisor e cinco slides de material complementar. O slide 7 reconstrói um caso sintético a partir da [evidência S4-07](https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/docs/sprint-4/evidence/s4-07-local.md#resposta-perdida-na-ativação), sem depender de demonstração ao vivo.

[Baixar PDF 16:9, sem notas](crypto-agile-financial-integrations.pdf) (18 páginas). Os slides 7–9 apresentam resultados do [arquivo histórico das Sprints 1–4](https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/tree/837d82396ef04fc0b042c979d8d129271ec25ee2), e o slide 18 mostra as diferenças de bytes por enlace na troca de formato v1→v2 do [ensaio exploratório da Sprint 5](../../bench/evidence/s5-ensaio-curto.zip). A campanha oficial ficou em **0/45 execuções**; também permanecem pendentes a comparação estatística de desempenho em ambiente nativo e o aceite integral do MVP. Consulte os [resultados e limites](../../README.md#resultados-e-limites) e o [plano de coleta (ADR 0004)](../adr/0004-recorte-coleta-final.md#decisão).

O [arquivo editável](index.html) contém os diagramas em HTML/SVG e as notas cronometradas nos blocos `aside.notes`; a [folha de estilos](slides.css) define a grade, a paleta e a fonte Inter.

## Apresentar

Na raiz do repositório, com Node.js/npm e Python 3 (PowerShell):

```powershell
npm.cmd --prefix docs/apresentacao ci
py -m http.server 8000 --bind 127.0.0.1
```

Abra <http://127.0.0.1:8000/docs/apresentacao/>. Use as **setas** para navegar, **F** para tela cheia, **Esc** para visão geral e **S** para as notas do apresentador (permita pop-ups). Encerre a apresentação principal no slide 12. No macOS/Linux, use `npm` e `python3`. Depois da instalação, os slides e as notas funcionam sem internet. As fontes históricas apontam para o GitHub; as fontes da Sprint 5 são arquivos deste checkout (`README.md` da raiz e o ZIP, que contém `relatorio.md` e `matriz-T01-T14.md`).

## Exportar

Abra <http://127.0.0.1:8000/docs/apresentacao/?print-pdf> no Chrome ou Edge. Na impressão, escolha **Salvar como PDF**, escala padrão, sem margens, com gráficos de plano de fundo e sem cabeçalhos/rodapés do navegador. Salve como `crypto-agile-financial-integrations.pdf` e confira a paginação em 16:9, sem notas.

No PDF versionado, os links para o README raiz e o ZIP são relativos à pasta `docs/apresentacao/`. Ao reexportar de um servidor local, confira se o navegador gravou esses links com `localhost` ou `127.0.0.1`; antes de distribuir, ajuste-os para caminhos relativos ao PDF ou para URLs já publicadas. Se o leitor de PDF bloquear links relativos, use os links acima ou abra o HTML no checkout.

## Material de contingência

A [versão de contingência da Sprint 5](contingencia.html) é autocontida e separada da apresentação oficial. Para exportar suas seis páginas, abra-a no Chromium ou Edge e use **Imprimir → Salvar como PDF** em outro arquivo, com escala padrão, gráficos de fundo habilitados e sem cabeçalhos ou rodapés. Consulte o [roteiro de demonstração](../CONTINGENCIA-SPRINT-5.md#roteiro-de-demonstração). Não inclua caminhos do pacote privado, dados reais ou resultados não aceitos.
