# Sondagem isolada SOAP ML-DSA-65

Esta prova **não habilita SOAP PQ no serviço**. Ela reavalia a falha histórica
do SignXML 5.3.1 com SignXML 5.4.0 e a URI exata do
`draft-eastlake-rfc9231bis-xmlsec-uris-11`. Preserva `scripts/verify-migration/`,
que testa a rejeição observada na versão histórica. Executar na raiz, em um
checkout confiável, com Docker Linux `amd64` e a imagem local
`cafi-migration-peer:v2` preparada conforme
[`scripts/verify-migration/README.md`](../verify-migration/README.md).

Em PowerShell:

```powershell
$repo = (Get-Location).Path
docker run --rm --mount "type=bind,source=$repo,target=/work,readonly" -w /work cafi-migration-peer:v2 sh -c 'python -m pip install --no-deps --require-hashes --target /tmp/signxml -r scripts/verify-soap-pq/requirements.txt --disable-pip-version-check -q && PYTHONPATH=/tmp/signxml:/work python -B scripts/verify-soap-pq/probe.py'
```

O contêiner descartável usa as dependências da imagem histórica
(`cryptography 50.0.2`, `lxml 6.1.3`) e instala apenas o wheel puro fixado
por versão e SHA-256, fora do checkout. O script gera chaves e certificados
efêmeros em memória; o certificado é apenas um portador **fora do wire**
da chave pública fixada para SignXML, não uma identidade TLS ou uma confiança
conferida a `KeyInfo`. Não publica mensagens, chaves, certificados ou boletas.

Para `QUERY_ADMIN_RECORD` e `ERROR`/SOAP Fault, confere nos dois sentidos
o `Body` real, `#body`, Exclusive C14N, SHA-256, a URI ML-DSA-65, contexto
vazio e a chave fixada. Exercita adulteração do Body, Body duplicado,
referência externa, método trocado, assinatura ausente e chave incorreta.
A construção do pedido no sentido CAFI usa **o formato e a canonicalização**
de `c1/wsse.py`, mas uma assinatura efêmera via `cryptography`, não a
assinatura de produção; o sentido inverso usa o assinador SignXML. O
verificador da forma CAFI é parte **desta sondagem**, não o `decode` do
serviço. Apenas algumas recusas são cruzadas com o SignXML; as demais são
checagens do perfil restrito. Uma execução positiva não prova interoperabilidade
com xmlsec, WSS4J, TLS, PostgreSQL, política de serviço ou fluxo financeiro.

Antes de propor ativação, ainda é necessário: uma segunda implementação
XMLDSig com build que contenha a URI do draft; emissão/verificação dos
pedidos, respostas e Faults do conector em ambos os sentidos; negatives
de parsing, identidade, expiração e autorização; regressão v1/v2 e T05/T07/T14.
DUAL é decisão separada. A URI ainda não constava do registro IANA consultado
na [ADR 0002](../../docs/adr/0002-formatos-migracao.md).
