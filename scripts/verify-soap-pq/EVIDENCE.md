# Resultado exploratório — 2026-12-07

- Base: `feature/sprint-4-migracao`, HEAD inicial `d486b2d`, árvore limpa
  antes da investigação; esta prova foi executada sobre a árvore modificada.
- Ambiente: Docker Engine Linux `amd64` no host Windows; imagem local
  `cafi-migration-peer:v2` SHA-256
  `b59d7bb7217e93e22236f768dbdfae436a6746618236a91c7ce972cfcaa7a202`;
  CPython 3.13.11, `cryptography 50.0.2`, `lxml 6.1.3`, SignXML 5.4.0
  instalado com o hash em `requirements.txt` somente no contêiner efêmero.
- Comando: o da [reprodução](README.md) na raiz. Saída 0: dois casos
  (`QUERY_ADMIN_RECORD`, `ERROR`/Fault) cruzaram o formato XMLDSig CAFI
  com o verificador SignXML e a assinatura SignXML com a verificação
  restrita da sondagem; 14 recusas controladas passaram (cinco
  mutações de forma/assinatura, Body alterado no SignXML e chave pública
  incorreta, em cada caso). Sem skips nesse recorte.
- `git diff --cached --check`: saída 0 após preparar os seis arquivos
  desta tarefa; o diff preparado foi inspecionado. `git diff --check`
  antes do preparo terminou com saída 0 e avisos locais LF/CRLF.
- Limite: o assinador/verificador da sondagem não são o conector SOAP
  operacional. Não houve xmlsec local como segundo motor XMLDSig,
  serviços/HTTP/mTLS/PostgreSQL, resposta de sucesso completa, testes de
  política ou matriz C2/C3/C5/C6 SOAP. O gate de suporte SOAP PQ continua
  **bloqueado**; o caso histórico SignXML 5.3.1 não foi alterado nem
  reexecutado aqui.
