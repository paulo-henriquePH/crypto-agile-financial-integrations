# Projeto e entregas

O projeto investiga o custo operacional e de compatibilidade da migração gradual de integrações financeiras REST/JSON e SOAP/XML para criptografia pós-quântica. O [README](../README.md) contém a questão de pesquisa, o exemplo da boleta, o escopo do MVP e o plano de cinco semanas.

## Estado do projeto

- **Sprint 1:** contratos REST e SOAP, modelos de boleta, estados e mensagens, vetores canônicos e assinados e provas isoladas de assinaturas e TLS. O [índice da sprint](../docs/sprint-1/README.md) identifica a revisão verificada, as evidências e os limites. O [plano da Sprint 1](../docs/SPRINT-1.md) é histórico, não um backlog para as próximas sprints.
- **Sprint 2:** o [C1 v1 histórico](../docs/sprint-2/README.md) executou o fluxo financeiro de laboratório e sua recuperação, no envelope próprio e em TLS 1.3/X25519.
- **Revisão pré-Sprint 3:** a [ADR 0002](../docs/adr/0002-formatos-migracao.md) separa efeito de formato de efeito da assinatura. A referência v2 usa JWS no REST e WS-Security clássico no SOAP. Consulte o [índice](../docs/sprint-3/README.md) para casos executados e bloqueios; a lacuna SOAP PQ não deve ser preenchida com o envelope histórico.
- **Sprint 3:** C1–C6 REST e C1/C4 SOAP v2 integrados, com instrumentação por camada (S3-07), matriz, regressão e contraprova (S3-08) reproduzidas em checkout limpo (S3-09); SOAP PQ segue bloqueado. Ver o [índice](../docs/sprint-3/README.md).
- **MVP planejado:** completar células elegíveis, migração de política, rotação de chaves e avaliação experimental conforme a [sequência de implementação](../SPEC.md#9-organização-e-sequência-de-implementação).

As provas isoladas não demonstram serviços funcionais, interoperabilidade de conectores, migração sob carga ou desempenho do fluxo integrado. O estado de cada entrega deve ser confirmado na documentação e nas evidências da revisão correspondente.
