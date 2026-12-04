# Resultados da Sprint 3 — Crypto-Agile Financial Integrations

Apresentação em português para banca acadêmica: 9 slides e aproximadamente 8 minutos com as notas.

Os rodapés apontam para as fontes locais da [revisão `96bf4cc`](https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/tree/96bf4cce1641d80581bfbb1f657e274d7fde9d7d/docs/sprint-3): [instrumentação funcional](../evidence/s3-07.json), [matriz integrada e contraprova](../evidence/s3-08.json) e [reprodução em cópia limpa](../evidence/s3-09.json). S3-08 e S3-09 documentam a mesma rodada integrada. O piloto sob carga, a mudança de política com operações em trânsito e o benchmark comparativo são etapas futuras.

## Abrir localmente

Na raiz do repositório, com Node.js/npm e Python 3 instalados (PowerShell):

```powershell
npm.cmd --prefix docs/sprint-3/apresentacao ci
py -m http.server 8000 --bind 127.0.0.1
```

Acesse <http://127.0.0.1:8000/docs/sprint-3/apresentacao/>. Use as setas para navegar, **F** para tela cheia, **Esc** para a visão geral e **S** para exibir as notas em uma segunda janela (permita pop-ups). No macOS/Linux, use `npm` em vez de `npm.cmd` e `python3` em vez de `py`.

Sirva pela raiz para que os links encontrem a SPEC, o README e as evidências. A instalação inicial baixa a versão fixada do Reveal.js; depois, os slides e as notas não precisam de internet. Não é necessário iniciar os serviços financeiros.
