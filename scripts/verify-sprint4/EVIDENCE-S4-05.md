# Evidência focada S4-05 — preparo, não gate integrado

- Revisão base `020fc8b`, branch `feature/s4-05-continuity`, árvore limpa antes da tarefa; alterações não commitadas. Windows, Python 3.15.2 via `py`, 2026-12-07. Somente dados sintéticos da fixture `s4-05-synthetic`.
- Após revisão independente S4-05 (`REQUER_CORRECAO`), `reconcile` passou a rejeitar explicitamente agenda sem operações. A fixture `fixtures/empty-schedule.json` reproduz 0 ofertadas/0 observadas e o teste exige `FAILED`, diagnóstico `empty schedule: no planned operations`, 0 skips; a entrada `{**schedule(...), "operations": []}` também é coberta.
- `py -B -m unittest discover -s scripts/verify-sprint4 -p test_continuity.py -v`: saída **0**, 7 testes, 0 skips. Abrange agenda/IDs, agenda vazia, tráfego sintético em ativação, emissor temporizado, perda, multiplicidade, testemunhos e mecanismo de falha controlada.
- `py -B scripts/verify-sprint4/fixtures.py --case nominal`: saída **0**, 9 operações ofertadas/observadas, 0 problemas, 0 skips, somente fixture.
- `py -B scripts/verify-sprint4/fixtures.py --case missing-operation`: saída **1 esperada**, 8/9 observadas, ausência nas dez etapas.
- `py -B scripts/verify-sprint4/fixtures.py --case duplicate-effect`: saída **1 esperada**, débito observado duas vezes.
- `py -B scripts/verify-sprint4/fixtures.py --case missing-witness`: saída **1 esperada**, `tlsServerGroup` ausente na admissão.
- `py -B scripts/verify-sprint4/fixtures.py --case response-lost`: saída **1 esperada**, recibo ausente, ainda sem consulta/recuperação integrada.
- `py -B scripts/verify-sprint4/fixtures.py --case restart-before-confirmation`: saída **1 esperada**, débito/crédito, histórico, snapshot e conciliação ausentes.
- `git diff --check`: saída **0**, mas não examina arquivos ainda não rastreados; estes foram inspecionados no escopo. Inicialmente `python` não encontrado (saída 1, alias Microsoft Store); repetição com `py` passou.

Sem Compose, serviços, PostgreSQL, TLS real, reinício real, piloto ou regressão S3. Sem S4-08: emissão não envia requests, reconciliador ainda exige uma tentativa e recibo por operação liquidada; recuperação com múltiplas tentativas e evidência administrativa/por direção exigem integração e extensão antes do gate T10/T11. Não há resultado de desempenho ou método experimental alterado.
