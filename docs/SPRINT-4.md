# Plano da Sprint 4 — migração e piloto

O objetivo da sprint era trocar políticas criptográficas e rotacionar chaves com operações em andamento, sem perder nem duplicar efeitos, e preparar a coleta da Sprint 5. O resultado está no [índice da sprint](sprint-4/README.md). Os critérios detalhados de aceite estão na [matriz](sprint-4/scope.md). A regra temporal da ativação está na [SPEC §5](../SPEC.md#migração-e-rotação).

## Ponto de partida

A Sprint 3 terminou com C1–C6 no REST e C1/C4 no SOAP funcionando, mas com políticas estáticas: cada cenário subia já na configuração final. Faltavam a ativação de uma política nova com tráfego em andamento, a rotação de chaves, conexões persistentes e um piloto de medição. O SOAP pós-quântico continuava bloqueado e ficou fora da sprint.

## Tarefas

| Tarefa | O que entrega | Situação |
|---|---|---|
| S4-01 — Interfaces e regras | Contrato interno da decisão de política por enlace e direção, regra temporal de `activateAt` e `acceptPreviousUntil` e tratamento de ativação parcial e reinício | Definição documental concluída; [validação funcional posterior parcial](sprint-4/evidence/encerramento.md#s4-01--definição-e-cobertura-funcional) |
| S4-02 — Política, chaves e operador | Versões imutáveis de política, confirmação dos dois pares antes de agendar, ativação persistida, janela, revogação e rotação de chaves de mensagem, com auditoria | Feita |
| S4-03 — Conexões | Conexões persistentes separadas por política; depois de A, nenhuma requisição nova entra na conexão antiga, e as já aceitas terminam no prazo | Feita |
| S4-04 — Recuperação de mensagens | Diário com os bytes de cada tentativa; consulta antes de reenviar e reenvio só após ausência assinada | Feita |
| S4-05 — Verificador de continuidade | Carga com IDs determinísticos e conciliação por ID, que detecta ausência, duplicidade e testemunho faltante | Feita |
| S4-06 — Preparação do piloto | Gerador *open-loop*, manifesto por execução e operação equivalente REST/SOAP para benchmark | Feita |
| S4-07 — Integração nos três enlaces | Política dinâmica, conexões e recuperação ligadas aos serviços reais, nos dois sentidos | Feita |
| S4-08 — Matriz de migração | Nove transições com carga e operações em trânsito, controles negativos, regressão da Sprint 3 e contraprova | Feita |
| S4-09 — Piloto | 37 cenários, três repetições cada, para calibrar rede, carga e fontes de medida | Feita; cinco séries instáveis |
| S4-10 — Repetição independente | Matriz, contraprova e coleta curta repetidas por outra pessoa em checkout limpo | Feita |

## O que mudou no plano

O plano previa levar à Sprint 5 o protocolo completo do README: 30 execuções por cenário, RTT emulado de 20 e 80 ms e concorrência de até 32 clientes. Com a migração funcionando e só uma sprint pela frente, reduzimos a coleta ao que responde à pergunta de pesquisa: primeiro a migração, depois bytes e compatibilidade, e por último os tempos, num host nativo. A justificativa está na [ADR 0004](adr/0004-recorte-coleta-final.md).
