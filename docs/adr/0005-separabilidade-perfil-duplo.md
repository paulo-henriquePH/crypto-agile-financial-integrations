# ADR 0005 — Separabilidade das assinaturas no perfil duplo

**Status:** aceita para o laboratório. **Data:** 2026-12-10.

## Contexto

No REST v2, o perfil duplo (C3 e C6) é um JWS General JSON com duas assinaturas independentes sobre o mesmo payload: uma ES256 e uma ML-DSA-65. O feedback da Sprint 3 apontou que, se alguém remover a assinatura ML-DSA, o que sobra continua sendo um JWS ES256 válido, e só a política local do receptor impede que ele seja aceito. A pergunta é se a política por enlace basta durante a transição, quando parte dos participantes ainda aceita só ECDSA.

## O que o IETF diz

- O [RFC 9955](https://datatracker.ietf.org/doc/rfc9955/) (informativo, julho de 2026) chama de *stripping* o ataque de pegar uma assinatura híbrida e apresentar uma das componentes a um verificador que só conhece aquele algoritmo. Ele define dois níveis de proteção. Na **não separabilidade fraca**, a remoção é possível, mas a assinatura que sobra carrega um artefato que denuncia a separação. Na **não separabilidade forte**, a assinatura que sobra simplesmente não verifica. Concatenar assinaturas sem nenhum artefato fica no ponto mais fraco do espectro. Se o artefato estiver na mensagem, o RFC classifica como fraca, mas não forte.
- O [RFC 10073](https://datatracker.ietf.org/doc/rfc10073/) (Composite ML-DSA para X.509, novembro de 2026) resolve isso com uma assinatura única. A mensagem efetivamente assinada é `Prefix || Label || len(ctx) || ctx || PH(M)`, e o rótulo do algoritmo composto também entra como contexto do ML-DSA. O documento declara não separabilidade fraca.
- O [draft-ietf-jose-pq-composite-sigs-07](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/) leva a mesma construção para JOSE, com um único `alg` (por exemplo, `ML-DSA-65-ES256`) e um único valor de assinatura. Ainda é Internet-Draft.

## O que o nosso formato faz

O payload assinado do JWS v2 já declara `signatureProfile` e a lista de `signers`, e o verificador do projeto exige que eles coincidam com a política do enlace. O teste [`test_dual_separability.py`](../../tests/c1/test_dual_separability.py) mostra quatro coisas:

1. Depois de remover a assinatura ML-DSA, a ES256 restante verifica normalmente com uma verificação JWS genérica, que só confere a assinatura.
2. Um receptor configurado para o perfil duplo recusa a mensagem por faltar uma assinatura.
3. Um receptor configurado só para ES256 também recusa, porque o payload declara `DUAL`.
4. Trocar o perfil declarado para `ECDSA` invalida a assinatura ES256 que sobrou.

Pela classificação do RFC 9955, o nosso perfil duplo tem **não separabilidade fraca**, com o artefato dentro da mensagem, e **não tem a forte**. A proteção depende de o receptor ler o perfil declarado. Uma biblioteca JOSE genérica não faz isso, porque o campo está no payload e não num cabeçalho marcado como `crit`.

## Alternativas

- **Assinatura composta** (`ML-DSA-65-ES256`, draft JOSE): uma única assinatura com não separabilidade fraca no próprio algoritmo.
- **Perfil declarado em cabeçalho protegido com `crit`:** obriga qualquer biblioteca JOSE a entender o campo, mas muda o contrato v2.
- **Política por enlace com o perfil declarado no payload,** como já está implementado.

## Decisão

Manter, durante a transição, a política por enlace junto com o perfil declarado no payload. Não adotar a assinatura composta agora.

A política por enlace é o controle que de fato importa. Enquanto um receptor aceitar ES256 sozinho de um remetente, um adversário capaz de forjar ECDSA forja diretamente uma mensagem ES256 nova, sem precisar remover nada de uma mensagem dupla. Nesse enlace, a separabilidade não muda o risco. O que impede o *downgrade* é fechar a aceitação do perfil antigo assim que o enlace migra, e isso a Sprint 4 já faz com a janela `acceptPreviousUntil`, sem retorno automático ao perfil anterior. O perfil declarado cobre o caso que sobra: impede que uma mensagem emitida como dupla seja aceita como se tivesse sido só clássica, por um participante que ainda está em ECDSA.

A assinatura composta daria não separabilidade fraca no nível da própria assinatura. Mas exigiria um `alg` que ainda é draft e um combinador que não faz parte das versões fixadas da stack. Teríamos de implementá-lo, e o README veda combinações criptográficas próprias.

## Consequências e limites

- Num ecossistema real, cada participante teria de verificar o perfil declarado. Isso é regra do contrato v2, não comportamento padrão de JWS. Uma alternativa compatível com bibliotecas genéricas seria declarar o perfil num cabeçalho protegido listado em `crit`, mas isso muda o contrato e exigiria um binding v3.
- Quando o draft JOSE virar RFC e houver suporte nas bibliotecas, a composta passa a ser a candidata natural para o perfil duplo. Ela também economizaria alguns bytes, porque haveria um só cabeçalho e um só valor de assinatura.
- O SOAP não entra nesta análise, porque o SOAP pós-quântico continua bloqueado.
