# Sprint 1 — contratos e provas isoladas

A Sprint 1 definiu o que as integrações trocam: o modelo da boleta e seus estados, os contratos REST (OpenAPI) e SOAP (WSDL/XSD) e o formato das mensagens assinadas, com vetores de teste. Também confirmou, fora dos serviços, que a stack escolhida assina e verifica com ECDSA P-256 e ML-DSA-65 e negocia TLS 1.3 tanto com X25519 quanto com o grupo híbrido X25519MLKEM768.

Com isso, as sprints seguintes passaram a implementar os serviços sobre contratos congelados. Um erro de formato ou de primitiva já não se confunde com um erro de integração.

## O que ficou pronto

- [Boleta, estados e eventos](../../contracts/schemas/), com as [transições](../../contracts/domain/) e [fixtures sintéticas](../../fixtures/).
- [Contratos REST](../../contracts/openapi/) da plataforma e do custodiante e [contrato SOAP](../../contracts/soap/) do administrador.
- [Corpus de mensagens assinadas](../../contracts/vectors/signed/): 27 mensagens e 36 assinaturas reais, além de vetores de canonicalização [JSON](../../contracts/vectors/json/) e [XML](../../contracts/vectors/xml/).
- Provas isoladas de [assinatura](../../spikes/signatures/) e de [TLS](../../spikes/tls/), com casos negativos.
- [Decisão de stack](../adr/0001-stack.md) e [modelo de ameaças](../security/threat-model.md).

## O que ainda não existia

Nenhum serviço financeiro rodava. Não havia banco, conectores, troca real entre participantes nem migração. As provas mostravam que os algoritmos e os grupos TLS funcionam na stack, não que funcionam no fluxo.

## Como reproduzir

Em checkout limpo, com PowerShell e Docker em modo Linux `amd64`:

```powershell
powershell -NoProfile -File scripts/verify-sprint1/verify.ps1
```

Pré-requisitos e opções estão no [roteiro do verificador](../../scripts/verify-sprint1/README.md). Commits verificados, relatórios, hashes e a matriz requisito → evidência ficam no [registro de evidências](evidence/registro.md).
