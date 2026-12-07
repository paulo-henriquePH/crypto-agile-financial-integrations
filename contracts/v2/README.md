# Binding v2 — experimento de migração

Este binding é incompatível na rede com [REST v1](../openapi/) e [SOAP v1](../soap/). `schemaVersion: "1.0"` (ou `SchemaVersion`) ainda identifica o modelo lógico, não o binding de rede. A identidade da integração escolhe uma única família e um único perfil estático por enlace; cada direção tem seus próprios signatários autorizados. Não negociar por cabeçalho, URL, assinatura que passou ou erro. Os endpoints abaixo só processam mensagens sob a configuração correspondente. A [ADR 0002](../../docs/adr/0002-formatos-migracao.md) registra a migração e os limites.

## REST

Os quatro caminhos POST do [OpenAPI v2](rest.yaml) mantêm semântica, estados, validade e códigos v1. O tipo em pedidos, retornos e erros assinados é `application/jose+json`. O emissor usa JWS General JSON mesmo com uma assinatura. O `payload` JWS é Base64url sem padding do UTF-8 de JCS de `{protected, payload}`; não inclui o array de assinaturas v1. O verificador não recanonicaliza os segmentos recebidos. Rejeita membros ou chaves JSON duplicados no objeto externo, em cada header e no payload decodificado; o modelo lógico preserva strings financeiras e rejeita campos desconhecidos.

| Política | Assinaturas em ordem | Valor bruto na rede antes de Base64url |
|---|---|---|
| `jws-es256` | `ES256` | P-256 `r || s` (64 B), não DER |
| `jws-ml65` | `ML-DSA-65` | ML-DSA puro com contexto vazio (3309 B) |
| `jws-dual` | `ES256`, `ML-DSA-65` | Duas assinaturas independentes; exigir ambas |

Únicos membros do header protegido JWS: `alg`, `kid`, `typ` (`cafi-v2+jws`). Cada assinatura cobre `ASCII(protected_b64url + "." + payload_b64url)`. O `protected` **dentro** do payload contém o contexto lógico v1 e manifesta o `signatureProfile` e os `signers` (IDs lógicos `ECDSA-P256-SHA256` e `ML-DSA-65`); deve corresponder exatamente à política e aos headers protegidos. Não aceitar chaves/certificados/URLs da mensagem, `header` desprotegido, payload externo ou outras serializações. Chaves locais são SPKI; se distribuídas como JWK, usar EC P-256 ou AKP da RFC 9964, sempre por canal autenticado fora da mensagem. A resposta de criação aponta para `/v2/operations/{operationId}` em `Location`.

## SOAP 1.2

O [WSDL v2](administrator.wsdl) usa `/v2/soap` e ações `urn:cafi:administrator:v2:*`. O contrato de segurança obrigatório complementa o WSDL: um único `s:Header/wsse:Security` com `s:mustUnderstand="true"` e um único `ds:Signature`, sem `KeyInfo`. O `s:Body wsu:Id="body"` contém diretamente `c:SignedContent` (`urn:cafi:v1`) ou `s:Fault/s:Detail/c:SignedContent`. A chave P-256 é conhecida pelos pares e a lista lógica assinada deve corresponder à chave autorizada.

`SignedInfo` e a única transformação de `Reference URI="#body"` usam Exclusive C14N sem comentários; o digest do Body, incluindo Fault inteiro, é SHA-256 (`http://www.w3.org/2001/04/xmlenc#sha256`). `SignatureMethod` é `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256`, com `SignatureValue` em Base64 padrão de 64 bytes `r || s`. O verificador não resolve URI de forma genérica: só verifica o Body selecionado pela estrutura, com o único ID; entrega à aplicação o `SignedContent` dessa mesma árvore. Cabeçalhos não selecionam ação, identidade ou política; `Fault/Code`, `Reason` e status não substituem o erro assinado. Limites: 256 KiB e profundidade 32. Não há serviço WS-Policy, perfil de token X.509, XML com ML-DSA ou perfil duplo disponível neste binding.

## Provisionamento e compatibilidade

Use identidades novas, volumes separados e `CAFI_WIRE_PROFILE` apenas no provisionador offline de **cada** enlace. Use os valores da tabela no REST e `wsse-es256` no SOAP. `legacy` gera o registro histórico; nos novos registros uma configuração explícita acompanha as chaves públicas. Ambos os participantes precisam receber o binding escolhido antes de iniciar os serviços. As mesmas regras financeiras, banco e recibos continuam em uso; não converta os bytes de tentativas antigas nem use v2 antes de aplicar todas as migrações históricas. Para migração operacional, consulte a ADR; esse mecanismo estático não ativa políticas em voo.

Consulte os [vetores reproduzíveis](../vectors/v2/) e o [verificador](../../scripts/verify-migration/README.md).
