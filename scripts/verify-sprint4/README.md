# S4-05 — preparo do oráculo de continuidade

Somente Python 3.9+ da biblioteca padrão; sem Docker, banco ou serviços. Agenda de chegada constante, IDs UUIDv5 determinísticos por `runId`, operação, tentativa e mensagem. O `at` da trilha é milissegundo relativo ao início da execução; **não** é medida de latência. A ativação (`activateMs`) e o prazo de drenagem (`última chegada + drainMs`) são explícitos. Operação 3 da fixture atravessa a ativação, sem demonstrar comportamento real.

```powershell
py -B -m unittest discover -s scripts/verify-sprint4 -p test_continuity.py -v
py -B scripts/verify-sprint4/fixtures.py --case nominal
py -B scripts/verify-sprint4/fixtures.py --case missing-operation
py -B scripts/verify-sprint4/continuity.py schedule --run-id synthetic-001 --count 9 --interval-ms 100 --activate-ms 350 > $env:TEMP\s4-05-schedule.json
py -B scripts/verify-sprint4/continuity.py emit --schedule $env:TEMP\s4-05-schedule.json --max-lag-ms 50 > $env:TEMP\s4-05-offered.jsonl
py -B scripts/verify-sprint4/continuity.py reconcile --schedule $env:TEMP\s4-05-schedule.json --trace <trilha-completa.jsonl>
```

`schedule` emite JSON em stdout; `emit` respeita a taxa fixa sem aguardar resultado de serviço, registra horário observado, `lagMs` e `generatorMiss`, mas **não** envia requisições; o futuro adaptador precisa juntar esta saída às observações dos serviços. `reconcile` lê a trilha JSONL completa coletada **externamente** (um evento por linha) e retorna 0 apenas para testemunhos completos, 1 para inconsistência, 2 para entrada inválida. Agenda vazia (`fixtures/empty-schedule.json`) é inconsistência, nunca sucesso vacuamente verdadeiro. Atraso acima de `max-lag-ms` marca `generatorMiss` e invalida a trilha. Fixture nominal sai 0; falhas controladas saem 1 esperado, sem esconder diagnóstico. Os casos sintéticos `response-lost` e `restart-before-confirmation` são negativos de trilha incompleta, não simulam consulta/reemissão real. Não usar fixtures como fonte de desempenho ou resultado dos conectores.

Tipos obrigatórios: `offered`, `sent`, `attempt`, `admitted`, `receipt`, `debit`, `credit`, `history`, `snapshot`, `reconciliation`. Todos têm `runId`, `operationId`, `kind`, `at`; campos adicionais estão em `continuity.REQUIRED`. O oráculo reconcilia IDs de cada etapa, testemunho de política/grupo TLS dos dois extremos, correlação do recibo, efeito único de débito/crédito, histórico terminal, snapshot e conciliação. Entradas inesperadas ou ausentes falham fechadas. O adaptador de coleta dos serviços e as provas de ACK, chave, sessão, consulta, reemissão e recuperação ficam para S4-08; este preparo **não** atesta T10/T11, zero perdas real, nem o gate de migração.
