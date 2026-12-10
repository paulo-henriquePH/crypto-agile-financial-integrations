# S4-07 — integração local em 9 de dezembro de 2026

A branch de trabalho partiu de `438eb0a` no repositório de Paulo Henrique. Os dois merges autorizados foram S4-02 (`9d502ca`, merge `021280e`) e S4-04 (`e1503ca`, merge `b55c58a`). Ambos acrescentavam seções ao mesmo trecho final da ADR 0002. A resolução preservou as decisões sobre transporte, política e diário. Os resultados abaixo usam a árvore de trabalho sobre `b55c58a`. Os arquivos da candidata mencionada nas evidências de 8 de dezembro não estavam nas branches consultadas.

## Ambiente e verificações parciais

Host macOS 26.7.3 ARM64, Docker Engine 29.4.0 Linux aarch64 no OrbStack, Compose 5.1.2, contêineres Linux/amd64 por emulação, CPython 3.13.11, OpenSSL 3.5.9 e PostgreSQL 17.7 Bookworm. Cenários e volumes de teste isolados. Comandos relativos à raiz do checkout.

| Comando ou observação | Resultado |
|---|---|
| `git fetch --prune origin`, `git rev-parse origin/feature/sprint-4-migracao origin/feature/s4-02-policy origin/feature/s4-04-delivery` | As revisões conferem com os três identificadores acima. |
| `python3 -B deploy/persistence/lab.py up s407-focus-local-1209` em Downloads | O Docker falhou ao abrir o bind mount de `/lab/start.sh`, com `Operation not permitted`. Saída 1. O cenário foi removido. |
| Cópia dos mesmos fontes em `/private/tmp/cafi-s407-candidate`, seguida de `python3 -B deploy/persistence/lab.py up s407-focus-local-1209b` | O banco iniciou. `SHOW server_version` retornou 17.7. As migrações 009 e 010 constavam de `schema_migration` na base da plataforma. |
| `SELECT apply_delivery_resumes('custodian'),apply_delivery_resumes('administrator')` com as filas vazias | Resultado `0\|0`. Ao chamar `resolve_link_policy` com a credencial financeira, o PostgreSQL devolveu `42501`. |
| Inserção de um pedido administrativo para a última tentativa bloqueada em cada fila, seguida de duas chamadas a `apply_delivery_resumes` com o login da plataforma | A primeira chamada aplicou o pedido uma vez. A segunda retornou zero. As duas filas passaram a `UNKNOWN`, com uma tentativa e sem autorização de reenvio. Usou registros sintéticos no banco. |
| `python3 -B -m unittest discover -s scripts/verify-sprint4 -p test_continuity.py -q` | Sete testes focados do oráculo passaram. O comando só usou fixtures. |

O gate financeiro exige a perda da resposta após o commit, ativação observada e consulta autenticada sob a nova política. A consulta deve recuperar a operação original. O diário, os recibos dos dois participantes, os lançamentos, o snapshot e a conciliação determinam o resultado.

## Resposta perdida na ativação

`python3 -B deploy/platform/verify_activation_recovery.py` saiu com código 0 e zero skips no cenário `s407-activation-ad8173f6`. As três integrações usaram TLS 1.3, certificados mútuos e X25519. As sondas de cada par confirmaram o mesmo digest da candidata antes do agendamento. Cada base da integração continha quatro ACKs. A gestora e a plataforma usaram leitores distintos da mesma base no cenário. Custódia e administração usaram bases distintas em cada ponta.

A operação sintética foi `caede44a-ecfa-4ce2-af4d-ef21f3bdbe5e`. Os horários abaixo estão em UTC. A primeira coluna temporal foi coletada pelo par **depois** da transação que gravou o pedido e **antes** de emitir qualquer byte da resposta.

| Enlace | Transação já confirmada às | Ativação | Recuperação observada |
|---|---|---|---|
| Plataforma–custodiante REST | 12:33:39.069050 | 12:33:42.500858 | Um `SUBMIT_INSTRUCTION` v1 sem recibo local. Após timeout e reinício do custodiante, `QUERY_INSTRUCTION` em JWS v2 recuperou o histórico até `SETTLED`. |
| Plataforma–administrador SOAP | 12:34:44.084415 | 12:34:47.388310 | Um `REGISTER_OPERATION` v1 sem recibo local. Após timeout e reinício do administrador, `QUERY_ADMIN_RECORD` em WS-Security v2 confirmou o snapshot original. |

A gestora criou a operação em v1 e a consultou em v2. Nas duas recuperações, os hashes dos bytes do diário coincidiram com os recibos gravados nas bases dos destinatários. Os hashes das respostas coincidiram com os recibos locais. Cada diário tinha duas tentativas, sem autorização de reenvio. O SQL encontrou uma entrada por inbox, exatamente um `CASH_DEBIT` e um `ASSET_CREDIT`, saldo `51950.00`, posição `107` e um snapshot terminal. O worker de conciliação retornou `MATCHED`. O verificador removeu os volumes. SHA-256 do log completo da rodada: `c482358252ed016daec4a20d50ae14a6989002df0908df7215806cd937f973a9`.

A suíte de controle, sonda, fronteira, assinaturas e diário passou com 37 testes em 14,527 segundos no contêiner. A primeira repetição de `check_control_postgres.py` usou a base que já continha os dois pedidos de retomada da checagem anterior e falhou na asserção de fila exclusiva. Essa execução não aprova o gate PostgreSQL focado.

## Resposta cruzada e ausência

`python3 -B deploy/platform/verify_activation_recovery.py --crossing` executou uma segunda operação, `9053ed34-2a23-4109-a2d8-977f36cd03f1`, no cenário `s407-crossing-e970eb5e`. A barreira de teste aguardou A entre o commit do destinatário e a escolha da política de resposta. Nos três enlaces, o cliente verificou a resposta v2 ao pedido v1 na conexão original. Custódia e publicação registraram `v1|1|v2|2` no diário. A conciliação e os lançamentos conferiram. Saída 0, zero skips, SHA-256 do log `a4eb224a4a2d49cd76fb281fe5a0653e7a56d6c4c67dba0dd4aa6fec66e80720`.

A repetição em base recém-provisionada (`s407-focus-local-1209c`) passou nos 37 testes focados e nos dois scripts PostgreSQL (`tests/c1/check_control_postgres.py` e `tests/platform/check_delivery_postgres.py`). A sonda bilateral persistiu a prova de TLS e DUAL antes da agenda. O diário passou nos controles de presença, ausência correlacionada e consumo único de autorização REST/SOAP. Saída 0. Em cenários descartáveis separados, `python3 -B deploy/platform/verify_recovery.py expired` e `python3 -B deploy/platform/verify_administrator.py rollback_outage` passaram, cada um com saída 0 e zero skips. Esses dois exercícios usam o binding histórico.

## Reuso e contadores de transporte

No cenário persistente, duas consultas em v1 usaram o mesmo ID de conexão e as mesmas portas. Só a primeira registrou handshake. A consulta após A registrou novo handshake e admissão v2. O mesmo cenário completou a recuperação REST e SOAP e conferiu os lançamentos e a conciliação. SHA-256 do primeiro log: `401d9ec89494f7474339c97c98d6d4042ea7c009987c8a33fa8f7a74ecf53faa`.

A primeira execução dos 49 testes ampliados falhou no pareamento TCP. O cliente Linux registrou 2.516 bytes reconhecidos no TCP e 2.515 escritos no BIO. Uma leitura direta de `TCP_INFO` no socket conectado, antes do TLS, retornou 1 no cliente e 0 no servidor. Com 16 bytes de dados, o cliente passou a 17. O coletor agora mede a variação a partir da observação de cada socket antes do handshake. Os contadores de segmentos continuam incluindo o estabelecimento TCP. No mesmo ambiente, os 12 testes focados passaram em 6,413 s e os 49 ampliados em 32,244 s. A rodada que falhou foi preservada.

A revisão independente identificou três falhas na candidata inicial. Uma resposta v1 emitida antes de A, mas lida depois, era verificada apenas pela política nova. Uma troca de política durante a preparação do envio podia bloquear a fila REST ou SOAP. O administrador calculava o tamanho máximo da resposta com a política carregada ao iniciar. Após a correção, os 55 testes de controle, sonda, limites, transportes, métricas, diário e mudança de política no envio passaram em 24,587 s, sem skips. O teste de tamanho usa um snapshot no limite histórico que excede o limite em WS-Security.

## Repetição da candidata revisada

A cópia em `/private/tmp/cafi-s407-reviewed` correspondeu byte a byte aos 334 arquivos de implementação, contratos, fixtures e verificadores da árvore sobre `b55c58a`. SHA-256 do inventário: `4deb04e50e28085157337709a08fa23e3f747cb7e8caf8ed13a4a2a773536880`. O cálculo ordenou os caminhos de `git ls-files -co --exclude-standard` sob `c1`, `services`, `deploy`, `tests`, `contracts`, `scripts`, `spikes` e `fixtures`, excluiu Markdown e PDF, e acumulou cada caminho UTF-8 seguido de NUL e do SHA-256 binário do arquivo. Imagens das três pontas financeiras, IDs SHA-256 locais:

| Plataforma | Custodiante | Administrador |
|---|---|---|
| `34f635687148abfb49938a7419736947aa15e67671c9b969cb82f8133ec27015` | `e0948d6f6397ee3aebba3f4a185c4825b7f0f6ee3e0ad801c6458d353fc156b9` | `d873704296d15c2ac8468883f1650207ea0cdd70611e6df14916d955995163fb` |

O revisor repetiu 20 testes em contêiner isolado sem rede em 5,968 s, zero skips, e aprovou as três correções. O cenário `--delayed` (`s407-delayed-14e7709a`, operação `67caa58a-d1ab-4543-b55b-80e16351997a`) observou a resposta v1 emitida antes de A nos três enlaces e autenticada pelo cliente após A. Os prazos monotônicos restantes foram 5,137 s na gestora, 4,990 s na custódia e 5,493 s no administrador. Portas, IDs, assinaturas, recibos, efeito financeiro e conciliação conferiram. Saída 0, zero skips; SHA-256 do log `e9a235280bb890c4209238ff3015916114f12479a0c079eb1e87ff412c562f1b`.

| Rodada na mesma candidata | Operação | Saída | SHA-256 do log |
|---|---|---|---|
| Perda após commit, reinício e recuperação v2 (`--persistent`) | 327d2e0a-a5e8-4b36-81c3-8a112359c083 | 0 | `204f6ef1ad762653b5bd5df26fe347da72ee4df31af1eb099ff9599cf080f71e` |
| Resposta v2 na sessão v1 (`--crossing`) | 1bec8da2-7daa-4d4f-8e32-28f7934b722b | 0 | `9f413dc63296db38783c5c7c365cbc897be68b8470a67eb7f6d9fde655c69e58` |
| Retomada administrativa nos dois diários | Filas sintéticas independentes | 0 | `513a9ec448520789c448bcb10873fde830bc9051ae7cdc84b390e69750d0b98b` |

Nos dois cenários financeiros houve um débito, um crédito, um snapshot e conciliação `MATCHED`, com zero skips. No cenário persistente, cada um dos dois diários contém um comando original e uma consulta, e os hashes dos bytes coincidem com os recibos. No cenário de resposta cruzada, os três clientes autenticaram a resposta sob v2 na troca original admitida em v1. O cenário PostgreSQL de retomada consumiu uma autorização por fila; a segunda chamada devolveu zero.

### Reprodução

Usar um checkout legível pelo Docker. Preparar a imagem `cafi-transport:s2-03` pelo [roteiro de transporte](../../../spikes/s2-03/README.md). A partir da raiz:

```sh
docker build --platform linux/amd64 -f deploy/platform/Dockerfile -t cafi-platform:s4-live .
docker build --platform linux/amd64 -f deploy/custodian/Dockerfile --build-arg PLATFORM_IMAGE=cafi-platform:s4-live -t cafi-custodian:s4-live .
docker build --platform linux/amd64 -f deploy/administrator/Dockerfile --build-arg PLATFORM_IMAGE=cafi-platform:s4-live -t cafi-administrator:s4-live .
python3 -B deploy/platform/verify_activation_recovery.py
python3 -B deploy/platform/verify_activation_recovery.py --crossing
python3 -B deploy/platform/verify_activation_recovery.py --delayed
python3 -B deploy/platform/verify_activation_recovery.py --persistent
python3 -B deploy/platform/verify_policy_resume.py
```

A suíte ampliada usou a imagem `cafi-migration-peer:v2` construída conforme o [roteiro de migração](../../../scripts/verify-migration/README.md), ID `sha256:68436756932f4de10a77c7ade1bc79ec4b21fb13e15748ddd28d6a904ab255af`, com a cópia congelada montada em `/work`:

```sh
docker run --platform linux/amd64 --network none --rm --read-only \
  --tmpfs /tmp:rw,nosuid,nodev,size=64m -v "$PWD:/work:ro" -w /work -e PYTHONPATH=/work \
  cafi-migration-peer:v2 python -B -m unittest -q tests.c1.test_control tests.c1.test_control_probe \
  tests.c1.test_static_policy tests.c1.test_boundary tests.c1.test_standard_signatures \
  tests.platform.test_delivery_journal tests.c1.test_tls_groups tests.c1.test_persistent_tls \
  tests.c1.test_metrics tests.platform.test_activation_send tests.administrator.test_live_budget
```

Os verificadores criam projetos Compose com nomes próprios e removem os seus volumes ao sair. O processo de provisionamento atribui permissões ao leitor de cada enlace. A sonda abre uma sessão com o certificado de cada participante. Os serviços financeiros recebem somente o leitor do enlace e suas próprias credenciais. A perda da resposta é instrumentação do par de teste. O worker, a verificação criptográfica, o armazenamento e a liquidação são os do serviço.
