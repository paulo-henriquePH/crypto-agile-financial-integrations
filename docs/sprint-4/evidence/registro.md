# Sprint 4 — registro de evidências

Registro técnico da sprint: revisões, comandos, ambientes, hashes e evidência por tarefa. O resumo para leitura está no [índice da sprint](../README.md).

**Verificações locais concluídas.** A S4-07, a S4-08, o piloto S4-09 e a repetição independente S4-10 têm evidências locais. Consulte o [plano de desenvolvimento](../../SPRINT-4.md), a [matriz de aceite](../scope.md) e o [encerramento da Sprint 3](../../sprint-3/README.md) para a evidência de partida.

| Tasks | Artefatos esperados para o encerramento | Estado |
|---|---|---|
| S4-01 | [Baseline, interfaces, donos, bordas e matriz](../scope.md#ponto-de-partida-verificável--s4-01); [decisão de segurança](../../adr/0002-formatos-migracao.md#ativação-operacional-e-resposta-em-troca-antiga--s4-01) e [SPEC §5](../../../SPEC.md#migração-e-rotação) | Definição documental concluída; [cobertura funcional posterior e pendências](encerramento.md#s4-01--definição-e-cobertura-funcional). |
| S4-02–04, S4-07 | [Política, conexões e recuperação em PostgreSQL e TLS](s4-07-local.md) | S4-07 aprovada localmente |
| S4-05, S4-08 | [Matriz, contraprova, regressão C1 e conciliação de IDs/efeitos](s4-08-local.md) | S4-08 aprovada localmente. O replay das nove trilhas verificou 117 ordens conciliadas. As nove contraprovas detectaram a falta do grupo TLS. A regressão S3 passou nas oito células e sete suítes C1, com zero skips. |
| S4-06, S4-09 | [Evidência do piloto](s4-09-local.md) e [manifestos congelados](../pilot-manifests/suite.json) | 111 execuções validadas na auditoria. Cinco séries exigem nova verificação de estabilidade na Sprint 5. |
| S4-10 | [Repetição independente, contraprova e coleta curta](s4-10-local.md) | Nove células nominais, 117 ordens conciliadas, contraprova esperada e 37 cenários válidos na coleta curta. |

**T10 — convergência:** [definição do oráculo, proveniência e artefatos a recuperar](encerramento.md#t10--convergência). Sem os relatórios aprovados, os tempos por transição e enlace e as contagens completas continuam sem publicação.

## Evidências e reprodução

Versionar apenas resumos sanitizados. Para cada rodada, vincular revisão e estado da árvore, comando, `runId`, ambiente e digests, semente e parâmetros, casos, resultado, códigos de saída, skips, limitações e SHA-256 dos relatórios locais. Manter dados brutos, relatórios não sanitizados e segredos fora do Git; preservar diagnóstico e proveniência das falhas. Identificar nominal, negativos/contraprova e piloto separadamente.

O [runner da Sprint 3](../../../scripts/verify-sprint3/README.md#sprint-3--matriz-integrada-e-regressão-s3-08) é a referência de regressão, não o runner da Sprint 4. Acrescentar os comandos novos apenas depois de implementados e verificados. O roteiro final deve cobrir preparo isolado do ambiente, nominal (saída 0, zero skips obrigatórios), contraprova (saída não zero pela causa esperada), piloto e execução curta da coleta com os parâmetros fixados. Indicar pré-requisitos, configuração, saídas, critérios de validade e limpeza do ambiente de teste.

### Evidência documental S4-01

Partida: `develop` / HEAD `1d86a1b818efdebd2aad39092474f49504e76c6d`, branch `feature/sprint-4-migracao`, árvore limpa antes da edição; ambiente Windows/PowerShell no checkout local, 2026-12-07. Escopo: somente documentação em `docs/sprint-4/`, `SPEC.md` e complemento à ADR 0002. `git diff --check` terminou com saída 0 (avisos locais de normalização LF→CRLF); script documental `py -B -` conferiu existência e fragmentos de 89 referências locais nos quatro arquivos editados: 0 erros, saída 0. Não validou URLs externas. **Não** houve execução de serviços, testes T10/T11, piloto ou repetição da matriz da Sprint 3 nesta task. Resultados históricos permanecem vinculados à [evidência S3-08/09](../../sprint-3/README.md); não são resultados da presente revisão.
