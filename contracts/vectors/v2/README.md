# Vetores assinados para o binding v2

Os casos são gerados e assinados na execução do [par independente](../../../scripts/verify-migration/peer.py), com chaves efêmeras e relógio atual. Não há assinatura ilustrativa nem privada no corpus versionado. A [fixture da boleta](../../../fixtures/boletas/valid.json) recebe o mesmo `clientOrderId`, `tradeDate` e `settlementDate` em todas as células; o verificador confere a boleta persistida pelos três serviços e seu digest entre células.

| Vetor | Cobertura |
|---|---|
| [RFC 9964, Figura 4](https://www.rfc-editor.org/rfc/rfc9964.html#figure-4) | JWS Compact público ML-DSA-65; verifica os bytes de entrada e a assinatura publicada com OpenSSL EVP e JWCrypto. Não prova General JSON. |
| JWS General JSON | `ES256`, `ML-DSA-65`, `DUAL`: criação, replay e consulta, erro autenticado com valor financeiro numérico, submissão e consulta de custódia e ausência assinada. Rejeições antes de persistir: JSON com duplicata realmente assinado, chave incorreta, assinatura alterada, falta de cada assinante, signatário repetido, reclassificação assinada e duplo diante de participante clássico. |
| WS-Security | `GetOperation` produzido por SignXML; resultado e Fault da aplicação verificados independentemente, com Body incluindo `Fault`. `RegisterOperation` no cliente e serviço reais. Negativos com Body alterado ou duplicado, conteúdo duplicado, referência externa, DTD e URI ML-DSA do draft. |

O [corpus v1](../signed/) permanece inalterado e usa os verificadores históricos. Veja [reprodução](../../../scripts/verify-migration/README.md).

## Prova isolada S3-03

`tests/c1/test_standard_signatures.py` parte das 27 mensagens históricas para conferir os bytes canônicos congelados, sem convertê-los em vetores v2. Com chaves sintéticas efêmeras, produz JWS General JSON para cada combinação das duas interfaces REST, três classes (pedido, resultado e erro) e três perfis; confere os preimages distintos de DUAL e verifica as assinaturas com OpenSSL EVP e `cryptography` independente. Para SOAP clássico, assina e confere Body, `SignedInfo` e Fault completo. Negativos incluem ambas as assinaturas ausentes ou inválidas em DUAL, ordem, algoritmo, `keyId`, Body, digest e referência.

Em Docker Linux `amd64`, com a imagem do [par independente](../../../scripts/verify-migration/README.md) já preparada:

```powershell
docker run --rm --network none --mount "type=bind,source=$((Get-Location).Path),target=/work,readonly" -w /work -e PYTHONPATH=/work cafi-migration-peer:v2 python -B -m unittest tests.c1.test_standard_signatures -v
```

Para registrar cada digest e decisão sem versionar o relatório completo, acrescente um bind mount de um diretório externo em `/reports` e `-e CAFI_S3_03_REPORT=/reports/cafi-s3-03-signatures.json`. Exigir saída 0: o arquivo por si só não prova sucesso da suíte.

Este teste isolado não configura TLS nem persiste efeitos financeiros; o [roteiro de migração](../../../scripts/verify-migration/README.md) cobre separadamente o recorte preparatório com serviços e par independente. Não interpretar nenhum dos dois como aceite de S3-05/06 ou de TLS híbrido.
