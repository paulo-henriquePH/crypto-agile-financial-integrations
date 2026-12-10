# Projeto e entregas

O projeto investiga o custo operacional e de compatibilidade da migração gradual de integrações financeiras REST/JSON e SOAP/XML para criptografia pós-quântica. O [README](../README.md) contém a questão de pesquisa, o exemplo da boleta, o escopo do MVP e o plano de cinco semanas.

## Estado do projeto

Cada sprint tem um índice curto para leitura (`docs/sprint-N/README.md`) e um registro técnico separado (`docs/sprint-N/evidence/registro.md`) com revisões, comandos e hashes. Mantenha essa separação: o índice diz o que ficou pronto e o que isso permite; o registro guarda a proveniência.

- **Sprint 1:** contratos, vetores e provas isoladas de assinatura e TLS. [Índice](../docs/sprint-1/README.md).
- **Sprint 2:** fluxo C1 clássico com recuperação e conciliação, no envelope próprio. [Índice](../docs/sprint-2/README.md).
- **Sprint 3:** JWS e WS-Security como referência ([ADR 0002](../docs/adr/0002-formatos-migracao.md)); C1–C6 REST e C1/C4 SOAP com políticas estáticas; SOAP PQ bloqueado. [Índice](../docs/sprint-3/README.md).
- **Sprint 4:** ativação de políticas e rotação com operações em trânsito em nove transições, recuperação na ativação e piloto. [Índice](../docs/sprint-4/README.md).
- **Sprint 5 (planejada):** coleta reduzida da [ADR 0004](../docs/adr/0004-recorte-coleta-final.md), com a migração em primeiro lugar, custo de compatibilidade e host `amd64` nativo; análise e demonstração final.

As provas isoladas não demonstram serviços funcionais, interoperabilidade de conectores, migração sob carga ou desempenho do fluxo integrado. O estado de cada entrega deve ser confirmado na documentação e nas evidências da revisão correspondente.
