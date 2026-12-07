# Sprint 4 — índice

**Estado: planejamento documental.** Implementação, gate sob carga, piloto e repetição ainda não executados. Consulte o [plano de desenvolvimento](../SPRINT-4.md), a [matriz de aceite](scope.md) e o [encerramento da Sprint 3](../sprint-3/README.md#encerramento-da-sprint-3) para a evidência de partida.

| Tasks | Artefatos esperados para o encerramento | Estado |
|---|---|---|
| S4-01 | Baseline fixada, interfaces acordadas e decisões registradas | Pendente |
| S4-02–04, S4-07 | Política, conexões e recuperação integradas; verificações focadas com trilha sanitizada | Pendente |
| S4-05, S4-08 | Runner nominal e contraprova; resultados T10/T11, matriz regressiva e conciliação de IDs/efeitos | Pendente |
| S4-06, S4-09 | Scripts, manifesto versionado, parâmetros congelados e resumo do piloto com justificativas | Pendente |
| S4-10 | Roteiro com comandos reais e evidência de repetição independente, sem edição manual do banco | Pendente |

## Evidências e reprodução

Versionar apenas resumos sanitizados. Para cada rodada, vincular revisão e estado da árvore, comando, `runId`, ambiente e digests, semente e parâmetros, casos, resultado, códigos de saída, skips, limitações e SHA-256 dos relatórios locais. Manter dados brutos, relatórios não sanitizados e segredos fora do Git; preservar diagnóstico e proveniência das falhas. Identificar nominal, negativos/contraprova e piloto separadamente.

O [runner da Sprint 3](../../scripts/verify-sprint3/README.md#sprint-3--matriz-integrada-e-regressão-s3-08) é a referência de regressão, não o runner da Sprint 4. Acrescentar os comandos novos apenas depois de implementados e verificados. O roteiro final deve cobrir preparo isolado do ambiente, nominal (saída 0, zero skips obrigatórios), contraprova (saída não zero pela causa esperada), piloto e execução curta da coleta com os parâmetros fixados. Indicar pré-requisitos, configuração, saídas, critérios de validade e limpeza do ambiente de teste.
