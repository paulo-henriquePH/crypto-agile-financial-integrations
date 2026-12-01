# Vetores assinados para o binding v2

Os casos são gerados e assinados na execução do [par independente](../../../scripts/verify-migration/peer.py), com chaves efêmeras e relógio atual. Não há assinatura ilustrativa nem privada no corpus versionado. A [fixture da boleta](../../../fixtures/boletas/valid.json) recebe o mesmo `clientOrderId`, `tradeDate` e `settlementDate` em todas as células; o verificador confere a boleta persistida pelos três serviços e seu digest entre células.

| Vetor | Cobertura |
|---|---|
| [RFC 9964, Figura 4](https://www.rfc-editor.org/rfc/rfc9964.html#figure-4) | JWS Compact público ML-DSA-65; verifica os bytes de entrada e a assinatura publicada com OpenSSL EVP e JWCrypto. Não prova General JSON. |
| JWS General JSON | `ES256`, `ML-DSA-65`, `DUAL`: criação, replay e consulta, erro autenticado com valor financeiro numérico, submissão e consulta de custódia e ausência assinada. Rejeições antes de persistir: JSON com duplicata realmente assinado, chave incorreta, assinatura alterada, falta de cada assinante, signatário repetido, reclassificação assinada e duplo diante de participante clássico. |
| WS-Security | `GetOperation` produzido por SignXML; resultado e Fault da aplicação verificados independentemente, com Body incluindo `Fault`. `RegisterOperation` no cliente e serviço reais. Negativos com Body alterado ou duplicado, conteúdo duplicado, referência externa, DTD e URI ML-DSA do draft. |

O [corpus v1](../signed/) permanece inalterado e usa os verificadores históricos. Veja [reprodução](../../../scripts/verify-migration/README.md).
