# Sprint 2 — fluxo financeiro clássico (C1)

A Sprint 2 colocou o fluxo da boleta para funcionar de ponta a ponta no perfil clássico. A gestora cria a operação na plataforma por REST. A plataforma envia a instrução ao custodiante, também por REST, e ele simula a liquidação. Depois a plataforma publica o registro no administrador por SOAP, e a conciliação compara os três registros. Os três enlaces usam mTLS 1.3 com X25519 e assinatura ECDSA no envelope próprio do projeto.

O foco foi a robustez de uma integração financeira. O estado fica em PostgreSQL, com outbox e inbox, idempotência e retomada após reinício. Quando uma entrega fica sem confirmação, a plataforma consulta antes de reenviar e só reenvia diante de uma prova assinada de que o destinatário não recebeu a instrução. Isso dá a base para testar a migração pós-quântica sem confundir falha de integração com falha criptográfica.

## O que ficou pronto

- API da gestora, plataforma, custodiante REST e administrador SOAP 1.2, cada um com sua base.
- Operação liquidada (`SETTLED`) e conciliada (`MATCHED`) nos três enlaces, com um débito e um crédito.
- Testes de rejeição, reenvio idêntico, conflito de conteúdo, resposta perdida, reinício, indisponibilidade e divergência na conciliação.
- Repetição de todo o roteiro em checkout limpo, com sete suítes aprovadas e nenhum teste pulado.

## Limites

O envelope próprio não interopera com JWS nem com WS-Security. A [ADR 0002](../adr/0002-formatos-migracao.md) tratou isso na Sprint 3. Ainda não havia ML-DSA, perfil duplo nem TLS híbrido no fluxo, e a verificação local não é CI nem benchmark.

## Como reproduzir

Em checkout limpo, com Python 3.10+, Docker em modo Linux `amd64` e a imagem de transporte preparada conforme as [instruções da stack](../../spikes/s2-03/README.md):

```sh
python3 -B scripts/verify-sprint2/verify.py
```

O [manual do verificador](../../scripts/verify-sprint2/README.md) descreve as opções. Os relatórios por etapa e a matriz critério → evidência estão no [registro de evidências](evidence/registro.md).
