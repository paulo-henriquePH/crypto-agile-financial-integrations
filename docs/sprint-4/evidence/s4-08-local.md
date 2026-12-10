# S4-08 — verificação local da migração sob carga

Base local da plataforma, do custodiante e do administrador: `d2d313daddaabcedbd272461d838f4fb90ae3be5`. O repositório de origem é `paulo-henriquePH/crypto-agile-financial-integrations`. Os insumos são sintéticos. A S4-07 e as verificações por fixture têm [evidência própria](s4-07-local.md). O aceite da S4-08 depende das execuções integradas abaixo.

## Matriz aceita da S4-08

O comando de captura r17 executou as nove células em bases PostgreSQL isoladas, com mTLS nos três enlaces e o mesmo trio de imagens. A gestora confirmou as 117 ordens ofertadas. O oráculo final conferiu, por ID, a liquidação, um débito, um crédito, um snapshot terminal e a conciliação. As nove células terminaram dentro do prazo de 90 s após a última oferta.

| Célula | Execução | Confirmações / operações distintas | Margem de drenagem (s) | SHA-256 da trilha bruta |
|---|---|---:|---:|---|
| rotate-C3 | `s408-matrix-rotate-c3-86325a56` | 13/13 | 28,6 | `0c705d50f3dd9633e148f5a9093fdfdc10ed1d09a37432468f0971b73fa2fd0c` |
| C1-C5 | `s408-matrix-c1-c5-751fcd72` | 13/13 | 49,0 | `f046551501b7f45d0dbd800e947803671f562b2044d318a8928aecbe6295cb60` |
| C1-C3 | `s408-matrix-c1-c3-356baad2` | 13/13 | 20,1 | `0824556dcb81786b83b52800081a20fe44691c283ac57024af40a8da240ea166` |
| binding | `s408-matrix-binding-d77a2bb1` | 13/13 | 49,6 | `aae8977d006b6451a9092fa3559643ea049735616aa3414af947262943f4580c` |
| C1-C2 | `s408-matrix-c1-c2-218096d1` | 13/13 | 39,8 | `566c76ce4a72a4f3c7a4bcbbc42ef90e3751f2b78bf33e54ec719a5defedc19b` |
| C1-C4 | `s408-matrix-c1-c4-89d2985f` | 13/13 | 40,5 | `fa3fcb2399631c4b389135f7ed289cb51f4f4b1adeb32c766dfd8f25e56cc143` |
| C1-C6 | `s408-matrix-c1-c6-db7a0b58` | 13/13 | 18,6 | `f2dc26a52966b7e91595c3f8ea226b1479f8d1e55651a93910c32e9e217ece82` |
| rotate-C1 | `s408-matrix-rotate-c1-3c5b75b5` | 13/13 | 36,7 | `8b098c578a883d9e634c07ce2b914b41ee2b03c4237827e59fdf58f0439cecf0` |
| rotate-C2 | `s408-matrix-rotate-c2-e5ca77a0` | 13/13 | 30,6 | `ee10c0eb0ef39f1a04eeb03a74745320420197c8ca61678171ef62eef8f0c2a4` |

A captura retornou 1 com o oráculo original. Em C1→C6, uma leitura de sessão ociosa terminou depois da última das 11 trocas concluídas. O contador TLS aumentou 24 bytes na saída, sem novos bytes de entrada ou de aplicação. O diagnóstico não identifica o conteúdo desses 24 bytes nem a origem do fechamento. Em rotate-C2, o administrador preparou uma resposta 200 para consulta de uma operação que já estava registrada. A resposta assinada sob v1 não foi escrita no canal. A leitura posterior sob v2 produziu `MATCHED`. O oráculo anterior só tratava a interrupção de uma resposta 400 com `NOT_FOUND`. A revisão independente conferiu os dois caminhos e rejeitou mutações de recibo, envio e recuperação.

O replay completo das nove trilhas originais, sem editar os arquivos, retornou 0, `allNominalCellsPassed=true`, nenhuma célula ausente e zero skips. A comparação de fontes entre captura e replay apontou mudanças apenas em cinco arquivos de verificação offline e seus testes, em `scripts/verify-sprint4/`. Código dos serviços, sondas, carga, políticas, imagens observadas e dados capturados permaneceram idênticos. As nove contraprovas retornaram 1 por remoção do grupo TLS observado pelo custodiante.

```sh
python3 -B scripts/verify-sprint4/matrix.py --output "$RUN/matrix" --cases rotate-C3 C1-C5 C1-C3 binding C1-C2 C1-C4 C1-C6 rotate-C1 rotate-C2
python3 -B scripts/verify-sprint4/matrix.py --replay "$RUN/matrix/matrix.json" --output "$RUN/audited"
# Repetido para as nove células, cada uma com seu diretório de saída.
python3 -B scripts/verify-sprint4/matrix.py --counterproof "$RUN/matrix/C1-C6-trace.json" --output "$RUN/audited-negatives/C1-C6"
```

Revisão de partida: `d2d313daddaabcedbd272461d838f4fb90ae3be5` com modificações locais. Hash dos insumos da captura: `55281d432605e4238598be9a67c4b003019725e970d8bbf3869b35f029f3eecd`. Hash do verificador final: `62b940a3b367740885a9bf9ca27e15f83dcbdb2c51090c9c821f130b24c3ed28`. SHA-256 do relatório original: `ef8f9d1e8fa86373259a4e11f5eb19e5d56ea1eeac7b0702d47d747bfcd1335a`. SHA-256 do replay: `612257fae69b9a8d52bc967bdad15456133d9c80616c08ceb61ddd81d062ba65`. Imagens observadas nas nove células: platform `sha256:a19d56c3f17c260ca2c01c8f56443fb7a734c5c76f3e39bad7af468e85e51b43`, custodian `sha256:e66208663662dce3bf965044703b54ce766c7af3b9914968d995c8ded7b09fc0`, administrator `sha256:6dba89fab999ee7aaf8b6ed826ea8561296b7289c6fc59e9ddb2c8b0cf870e46`. A carga usou semente 408 e relógio monotônico. O host foi `macOS-26.7.3-arm64-arm-64bit` com Docker 29.4.0 e contêineres Linux/amd64. As margens são verificações funcionais em ambiente compartilhado.

## Recuperação de CREATE durante a migração C1→C4

A [decisão da S4-08](../../adr/0002-formatos-migracao.md#criação-da-gestora-com-resposta-perdida-durante-a-ativação-s4-08) permite uma tentativa idempotente sob a política v2 quando a gestora enviou a criação sob v1 e perdeu a resposta sem receber o UUID. O gate `python3 -B deploy/platform/verify_create_recovery.py --output "$RUN/create"` passou em 9 de dezembro de 2026 no projeto `s408-create-recovery-3ca942d0`, com PostgreSQL 17.7 e conexões mTLS novas. Saída 0, zero skips. O verificador manteve duas ordens em situações distintas na mesma ativação.

| Estado da primeira tentativa | Resultado observado pela gestora sob v2 | Resultado financeiro |
|---|---|---|
| Headers retidos antes da admissão; zero operações e recibos da ordem | `201`, UUID `80c054e2-0b36-4781-b3d5-442305c791f7` | Um débito de R$ 980,50, um crédito de uma unidade e `MATCHED` |
| Commit concluído; uma ordem e um recibo antes da perda da resposta | `200`, mesmo UUID `a108cf5b-abc9-43ae-8d79-feee7be9e668` | Um débito de R$ 980,50, um crédito de uma unidade e `MATCHED` |

O cliente observou EOF sem receber bytes de resposta nos dois casos. A segunda tentativa conservou a boleta e usou nova conexão e novo ID de mensagem. O banco confirmou duas ordens e três recibos de criação. A evidência de banco ficou restrita ao verificador. A revisão isolada confirmou a recusa de replay após headers incompletos, corpo truncado, assinatura inválida, escrita incerta ou segunda perda. O gate financeiro exercitou EOF no corte C1→C4; os controles de timeout e de outros fechamentos foram focados. Hash dos insumos: `61c3204ac14d3b3220cb1498ebc35a7e08199748ea16714e6a75373dab6f8440`. SHA-256 do relatório: `fee9478f9caeeb650d0db46ad184a115e7d6a68eac69007c2570652dee1fafc7`. Trilha: `1833d030e3fc75307f1f6b8f31a691c7f5613134c746c6e1c3f832bd7c17b6c4`.

## Controles da candidata r17

Os seis comandos de integração abaixo usaram o checkout da captura em 9 de dezembro de 2026 e terminaram com saída 0. Os hashes correspondem aos relatórios JSON de criação, carga e erros, e aos logs dos outros três comandos.

| Verificador em Python | Execução | Observação | SHA-256 |
|---|---|---|---|
| `deploy/platform/verify_create_recovery.py --output "$RUN/create"` | `s408-create-recovery-5512f8a0` | O POST sob v2 retornou 201 para a ordem ausente e 200 para a ordem já gravada. O banco confirmou um débito e um crédito por ordem. | `359bff09e06ddbb33cadffe79b050b32a6ef217391e7cb4d61bb04bcd048e7be` |
| `deploy/platform/verify_activation_recovery.py --persistent` | `s407-activation-5a4002ae` | A consulta sob v2 recuperou a resposta perdida após o commit. Um débito, um crédito, um snapshot e conciliação. | `ed15088ca314bcb7512331a34d8e3e5f6113465d55a613cc25e3fcdff2ea329d` |
| `deploy/platform/verify_loaded_recovery.py --output "$RUN/loaded"` | `s408-loaded-ae0de36b` | 17 ofertas, 17 ordens liquidadas e conciliadas, 34 lançamentos. | `cfa7c496ab67f583059fffe4ee6039b7d90a8cc721d4359f935a825c20816f34` |
| `deploy/platform/verify_activation_absence.py` | `s408-absence-3eba7dcc` | REST e SOAP confirmaram ausência sob v2 antes de autorizar um único reenvio. | `9326e0ffd5366c1834abcb47bea320b00cb02c1d2ee8a355429d867546a9b665` |
| `scripts/verify-sprint4/control_edges.py` | `s407-control-edges-94630f03` | Passaram os controles de borda da ativação. | `69d1ab113556feb9e7425ed5ab5c0af1f45db07e06e4d5db4f68982e5a2dc4e4` |
| `deploy/platform/verify_activation_errors.py --report "$RUN/errors.json"` | `s408-errors-81b3f3a0` | As três respostas de erro foram autenticadas. Saldos e contagens financeiras permaneceram iguais antes e depois. | `1dfc17b49d409a4e3edf4d7685579dfd268f819f6f45e18b59dbec2492c6fe9e` |

O checkout do verificador final passou nos 43 testes de `scripts/verify-sprint4` e em 41 testes focados de plataforma e TLS persistente. As duas execuções terminaram com saída 0 e zero skips na imagem `cafi-platform:s4-live`.

### Regressão final da Sprint 3

`python3 -B scripts/verify-sprint3/verify.py --seed 1470515329 --rfc9964 "$RFC9964" --report "$RUN/regression.json"` retornou 0 em 3.010,5 s. Passaram C1–C6 em REST, C1 e C4 em SOAP e as sete suítes C1, com zero skips. O relatório confirmou a mesma revisão e o mesmo estado do checkout no início e no fim. SHA-256 do relatório `e52d3636423310b19d198bc6db9658e6dd93c2f3e8a02eb847fc192813fc9720`.

`python3 -B scripts/verify-sprint3/verify.py --counterproof --report "$RUN/reg-negative.json"` retornou 1 em 76,3 s, com zero skips. Em C1-REST o verificador detectou a remoção do grupo TLS X25519 observado e a inconsistência entre os regimes da gestora e da plataforma. SHA-256 do relatório `c6c493f2cba58cb1ed209b7336c50985be94c16cea707f016ad4785de54449f0`.

Os cenários SOAP com ML-DSA ou DUAL permanecem bloqueados por compatibilidade. Nenhum deles entrou na contagem das oito células elegíveis. As durações identificam a execução funcional em imagens amd64 emuladas no Mac. A calibração de desempenho pertence ao piloto S4-09.

## Resultado da matriz r12 de 9 de dezembro de 2026

A matriz r12 retornou 1, com seis células aprovadas e três reprovadas. A coluna de confirmações conta respostas recebidas pela gestora dentro do prazo de 12 s. A coluna seguinte conta operações distintas no banco da plataforma. As causas das três reprovações estão no registro de execução.

| Célula | Confirmações / ofertas | Operações persistidas | Oráculo |
|---|---:|---:|---|
| C1-C6 | 13/13 | 13 | PASSED |
| binding | 3/13 | 12 | FAILED |
| C1-C2 | 13/13 | 13 | PASSED |
| C1-C3 | 13/13 | 13 | FAILED |
| C1-C4 | 13/13 | 13 | PASSED |
| C1-C5 | 13/13 | 13 | PASSED |
| rotate-C1 | 13/13 | 13 | PASSED |
| rotate-C2 | 13/13 | 13 | PASSED |
| rotate-C3 | 12/13 | 12 | FAILED |

O checkout de captura tinha HEAD `d2d313d` e modificações locais. O hash dos insumos antes e depois foi `454a20bc57f13793c5086cfdc098eb9afae17d8871ba5471477ff7abd5b05fa6`. SHA-256 do relatório da matriz: `30a479a5bb560eeeff52708b9c7e2ff4061123ff23b41bf9544c2a48a8a8c9e4`. Ambiente: macOS 26.7.3 arm64, Docker 29.4.0 em OrbStack, imagens Linux/amd64 e PostgreSQL 17.7. O host compartilhado foi usado para a verificação funcional.

### Repetição focada depois da revisão da sonda SOAP

`python3 -B scripts/verify-sprint4/matrix.py --cases C1-C3 binding --output "$RUN/focused-live"` retornou 1, zero skips. A carga manteve taxa, número de clientes e prazos. Binding passou com 13 confirmações e 13 operações conciliadas (`s408-matrix-binding-042cdece`). C1→C3 recebeu 12 confirmações para 13 operações persistidas (`s408-matrix-c1-c3-c9db8c4b`). A plataforma registrou `EmissionPolicyChanged` ao assinar a resposta da oferta `synthetic-408-8`; a gestora recebeu EOF. A operação já existia e chegou a `MATCHED`. Na rotação C3 da r12, a mesma oferta sintética em uma base independente também perdeu a resposta, mas nenhuma operação foi criada para ela. A gestora desconhecia o UUID nos dois casos. A observação de banco foi usada apenas pelo verificador.

Na repetição não ocorreu a recusa SOAP específica de cabeçalhos observada na r12. A nova sonda foi verificada com socket mTLS em teste isolado. Passaram 27 testes focados do oráculo, sem skips. O replay das nove trilhas r12 continuou reprovando as mesmas três células. A matriz completa segue aberta. Hash dos insumos r13: `01e68dcc549003b2e3eb9a9fb1e8b5a5aa41c976060d1fa1935ee03a066c3a6f`. SHA-256 da repetição: `86738dba6a9e142e165786d33543e367d6c595f38dfb5b2c9aa6ac4d007eae10`.

## Critérios da matriz

Cada célula usa bases e identidades descartáveis próprias. A agenda corrigida oferece 13 ordens em intervalos de cinco segundos, com dois clientes, fila de dois lugares e semente 408. Cada boleta representa uma unidade a R$ 980,50. A segunda ordem tem liquidação em 24 de novembro de 2026. As demais vencem no dia 23. O runner do custodiante avança para o dia 24 após observar A, mantendo uma operação em trânsito pela agenda financeira. O oráculo deve confirmar isso no histórico observado. A ativação usa o relógio UTC de segurança. A tolerância para atraso da chegada é 250 ms e a drenagem termina até 90 s após a última chegada programada. Esses parâmetros pertencem ao teste de continuidade.

O identificador lógico é `clientOrderId`. A resposta autenticada de criação liga esse ID ao UUID atribuído pela plataforma. O coletor procura cada operação nas três bases. Para cada tentativa, confronta IDs e hashes do diário com os recibos, as políticas e as observações dos dois extremos TLS. Cada liquidação exige um débito e um crédito pelos valores da boleta, histórico ordenado, snapshot terminal e conciliação `MATCHED`. A prova de trânsito exige identificar uma operação admitida antes de A cuja conciliação terminou após A. A convergência exige tráfego bilateral sob a nova política em cada enlace e a identificação de uso antigo posterior à ativação, caso exista.

As células REST cobrem a troca de binding, C1→C2 a C1→C6 e a rotação mantendo C1, C2 ou C3. O enlace SOAP conserva a assinatura ECDSA e usa X25519 ou X25519MLKEM768 conforme a célula. SOAP PQ/DUAL permanece fora do conjunto elegível.

## Comandos

Executar na raiz de um checkout legível pelo daemon Docker. Preparar a imagem base de transporte conforme a S4-07. O comando da matriz reconstrói as três imagens financeiras a partir deste checkout e confronta os IDs com os contêineres iniciados. Uma seleção parcial de células tem qualificação `focused`. Fornecer caminhos novos fora do checkout para as saídas. A contraprova parte de uma trilha financeira nominal que passou com os testemunhos de ambos os pares.

```sh
python3 -B scripts/verify-sprint4/matrix.py --output "$RUN/matriz" --seed 408
python3 -B scripts/verify-sprint4/continuity.py financial --trace "$RUN/matriz/binding-trace.json" --counterproof
python3 -B deploy/platform/verify_loaded_recovery.py --output "$RUN/perda-sob-carga"
python3 -B deploy/platform/verify_activation_absence.py
python3 -B deploy/platform/verify_activation_errors.py --report "$RUN/erros-cruzados.json"
python3 -B scripts/verify-sprint4/control_edges.py
python3 -B scripts/verify-sprint3/verify.py --rfc9964 "$RUN/rfc9964.txt" --report "$RUN/regressao.json"
python3 -B scripts/verify-sprint3/verify.py --counterproof --report "$RUN/contraprova-s3.json"
```

A contraprova financeira retira o grupo TLS observado pelo custodiante em uma cópia da trilha nominal. A saída esperada é 1 com diagnóstico do testemunho ausente. O runner da Sprint 3 tem sua própria contraprova independente. A regressão nominal usa o texto do RFC 9964 com SHA-256 `8c42035b948301b197d431de8b3f40019bdaa3bb40150dc523306923948f34cf`.

## Registro de execução

A regressão da Sprint 3 foi iniciada em um clone local limpo de `d2d313d` no mesmo host da S4-07, sem compartilhar checkout com a edição do coletor. A primeira descoberta dos 12 testes focados na imagem Linux/amd64 falhou na fixture de ritmo. Ela combinava a chegada real com um envio fictício fixado 2 ms após o horário programado. Sob atraso do processo, a fixture podia registrar o envio antes da chegada. A repetição usou relógio virtual somente nessa fixture. Os 12 testes então passaram em 2,968 s sem skips. O gerador da matriz manteve o relógio monotônico real e o seu limite de atraso.

O verificador do canal persistente distingue o fim da leitura ociosa de uma requisição em curso. Um ensaio local em sockets mTLS isolados observou o encerramento do cliente com h11 em IDLE/IDLE, o timeout de 1,503 s com o socket ainda aberto e a retirada do socket local. A matriz registra a última admissão da conexão e deve vinculá-la a uma resposta concluída. Qualquer evento sem essa origem reprova a coleta. O teste da sonda de preparo também reteve deliberadamente a linha READY incompleta. O limite de 0,3 s acionou a limpeza do contêiner de teste, confirmada em 0,408 s.

A regressão integrada da Sprint 3 na base limpa `d2d313d` passou nas seis células REST e nas duas células SOAP elegíveis, nos vetores e nas sete suítes C1. Saída 0, zero skips, 2361.2 s, semente 1470515329. SHA-256 do relatório externo: `9e22b322b6276dba1e205a7979c2c8b3077d2ffb246f4188d1fab49c3b40acc6`. A subexecução das sete suítes levou 1911.6 s, SHA-256 `1f8b8c915957751221fc8a0dae9cdd630d0c02bf5570e02c80a69e5782e38f16`.

A primeira execução da matriz (`s408-matrix-binding-ae91e021`) falhou no provisionamento das credenciais. Duas concessões simultâneas de CONNECT sobre a base da plataforma retornaram `tuple concurrently updated`. O runner passou a serializar o bootstrap dos leitores. A geração das chaves continua independente em cada ponta. A rodada falha não ofertou operações financeiras.

A contraprova separada da Sprint 3 saiu com código 1. A ausência do grupo observado na ponta plataforma tornou C1-REST inválida (`TLSv1.3/None` no registro). SHA-256 `df58bd9fb40d08daefe947f7dd264b55cdb9839d4b19d315b76ea8278d269be5`. A saída não zero confirma a detecção dessa omissão.

Na segunda execução de binding (`s408-matrix-binding-41779f36`), a plataforma confirmou oito das nove ordens. O gestor chegou à ativação enquanto assinava a quinta ordem e o controle local de política interrompeu a emissão. A célula reprovou. O cliente da matriz passou a conservar a boleta e o identificador da oferta quando observa essa interrupção antes da primeira chamada de escrita, com nova política e novo identificador de mensagem na próxima tentativa. O coletor cruza o registro local com a sessão autenticada encerrada no servidor antes da primeira admissão. A trilha original da rodada reprovada foi preservada.

A interrupção antes da escrita e o reinício do worker passaram nos dois destinos. Em REST e SOAP, a consulta sob v2 recebeu ausência autenticada e permitiu uma única reemissão. O comando `verify_activation_absence.py` terminou com saída 0 e zero skips (projeto `s408-absence-3bab8215`).

O gate de erros autenticados (`s408-errors-315a6d00`) passou nos três enlaces. Cada consulta sem registro entrou em v1 antes da ativação, e a resposta saiu depois em v2. A verificação bilateral confirmou as duas respostas REST 404 e o Fault SOAP, com correlação preservada. A comparação antes/depois confirmou a ausência de efeito de negócio. Saída 0, zero skips. SHA-256 do relatório JSON: `d70dc7ba0922d17e61eecd703d68d1929a9fc5c92e721855927bcfd90ad5bd6b`. SHA-256 do log do gate de interrupção antes da escrita: `60421cc2bc6e0a3d25cedbb557603f41ee11325cd366c38de9d8fb4dbc71b160`.

A primeira execução de `control_edges.py` parou antes dos controles negativos. O cenário usava diretamente o provisionamento paralelo e encontrou a mesma disputa de `GRANT CONNECT` na plataforma. O provisionamento sequencial passou ao método compartilhado pelos dois cenários. A execução por fixture com o snapshot da terceira rodada da matriz passou em 20 testes, zero skips (3,038 s).

Na terceira rodada (`s408-matrix-binding-8050cb7a`), as nove criações foram confirmadas, sem perdas no gerador. A coleta confirmou sete conciliações `MATCHED`; a instrução REST de `synthetic-408-3` e a publicação SOAP de `synthetic-408-5` ficaram `BLOCKED` com `RuntimeError`. A rodada reprovou por exceder o prazo de drenagem financeira. O log genérico de falha no peer não identifica a causa original. O relatório não conta essas ordens como recuperadas.

Um ensaio separado em TCP/mTLS encerrou o socket remoto após a leitura do pedido e antes da resposta. Na revisão `d2d313d`, a saída da sessão reutilizável substituía `TLSFailure(read)` por `RuntimeError: TLS handshake not finished`. O worker classificava o segundo erro como permanente. A correção entrega a exceção original ao encerrar os contextos da sessão e preserva a classificação `CONNECTION_LOST` prevista no worker. O mesmo teste falhou na base em 0,400 s e passou na candidata em 0,451 s; as tabelas de sessões do pool ficaram vazias. Na evidência da terceira rodada, o custodiante já tinha o recibo do pedido bloqueado e o administrador não tinha recibo da publicação bloqueada. A trilha dessa rodada não preservou a exceção interna de cada falha. Na candidata da quarta rodada passaram quatro testes do transporte persistente, 22 testes focados do verificador e seis de instrumentação de socket, sem skips.

A repetição dos controles de borda (`s407-control-edges-5692203f`, nome do projeto gerado pelo utilitário) passou com saída 0 e zero skips. A falha de preparo manteve v1. O par atrasado recusou a conexão híbrida e o cliente fez uma única tentativa. O reinício preservou a agenda e os estados duráveis. A resposta arquivada passou na janela com a chave `VERIFY_ONLY` e perdeu a autorização após a revogação. Na observação das 14:07:23,674 UTC, a resposta já havia expirado, inclusive com os cinco segundos de tolerância, e o leitor PostgreSQL retornou `PREVIOUS_CLOSED` com somente v2. O testemunho usou o mesmo SHA-256 da captura original. Os estados financeiros coincidiram nas comparações. SHA-256 do log: `0a86c0b499f79f45f686e6b6d768ae91cdf6f396cb945b19cfb816f3c4c4219b`.

Na quarta rodada (`s408-matrix-binding-37913c38`), as nove criações chegaram a `MATCHED`. A tentativa junto ao custodiante parou antes da escrita, enquanto a escrita SOAP falhou em uma conexão cujo par já havia encerrado por inatividade. A recuperação consultou os destinos, obteve ausência autenticada e consumiu uma prova por reemissão. O verificador da rodada ainda exigia testemunho de escrita concluída para a tentativa SOAP inconclusiva e a classificou como falha. O replay dos mesmos bytes, com o oráculo que correlaciona a falha, a sessão, a consulta e os efeitos, teve saída 0. A contraprova sobre uma cópia da mesma trilha retirou o grupo TLS observado pelo custodiante e teve saída 1 pelo diagnóstico esperado. A execução original conserva sua reprovação. A qualificação integral continua dependente das nove células na mesma candidata.

`s408-matrix-fourth/binding-trace.json` — SHA-256 `44bbc1396d661921f201bd1bf478caf62a6f6a60eb4ac2653171bd5e02298863`.

`s408-binding-r4-replay-root.json` — SHA-256 `51507fae92994cf90ed3e8e5c5ce23540b52f45c208336473fd07a6fc43c4cee`.

`s408-binding-r4-counter-root/counterproof.json` — SHA-256 `78c1b4df13ed4a529cb5f29aff42dc57836d0c721bfad5c3074ed2322b488866`.

Na revisão independente desse replay, substituindo o hash da escrita SOAP inconclusiva por zeros, duplicando a linha de falha da conciliação ou estendendo a prova de ausência até 2099, o oráculo intermediário ainda aprovava a trilha alterada. O replay acima e sua contraprova documentam um diagnóstico intermediário. A quarta trilha não possui o hash coletado dentro da chamada de escrita que falhou e não atende ao aceite nominal final.

Com as verificações estritas, o replay intacto da quarta trilha saiu com código 1. O coletor antigo não guardava os bytes da ausência assinada necessários para vincular a expiração da prova ao envelope original. O novo coletor guarda esses bytes só nas respostas `NOT_FOUND`, confere seu SHA-256 com o recibo e o diário, e extrai o prazo protegido. O verificador também exige um registro local específico de escrita inconclusiva. A mesma admissão de uma consulta que falhou só pode ser usada uma vez. A quinta rodada usa essa coleta desde o início.

Na primeira execução de perda após commit sob carga (`s408-loaded-b1290231`), as ondas de oito ordens foram ofertadas em REST e SOAP. A operação-alvo perdeu ambas as respostas, atravessou as ativações e foi recuperada por consulta após os reinícios. A execução integrada terminou com saída 1 porque a drenagem das 17 ordens não se completou no limite de 100 s. Foram preservados os dois registros individuais de recuperação e das ondas, mas a primeira versão do utilitário saiu antes de exportar a trilha financeira completa. A versão seguinte preserva a trilha quando esse limite expira.

A quinta rodada usou os hashes de escrita e os bytes protegidos de ausência. Em `binding` e C1→C4, oito ordens foram confirmadas e conciliadas. A quinta oferta encontrou a ativação entre o handshake autenticado e a entrega da sessão ao aplicativo. Foram observadas, respectivamente, as recusas locais `activation during handshake` e `session policy changed before registration`. A instrumentação seguinte só permite outra tentativa antes de qualquer admissão ou escrita, vinculando a identidade autenticada e o socket nos dois pares. Os ensaios isolados rejeitaram os controles com porta divergente, tentativa de escrita, versão inalterada e autenticação inválida.

Na mesma rodada, C1→C3 registrou `TLS_FAILURE` em uma publicação SOAP e timeout na leitura do servidor na mesma porta. Outro socket encontrou timeout ao enviar uma resposta de consulta. Um ensaio independente de mTLS reproduziu o vencimento tanto na leitura do corpo quanto na resposta quando os headers admitidos chegam perto do prazo ocioso. O canal reutilizado mantinha esse prazo mesmo após a nova admissão. A correção conserva o limite durante a espera pelos headers e usa o prazo da admissão para o restante da troca. O checkout do pool também descarta uma sessão cliente quando seu último prazo de admissão já passou. Nenhum erro genérico de TLS foi convertido em autorização de reenvio.

A quinta execução percorreu as nove células em processos e bases isolados. O comando retornou 1, zero skips. Foram registradas as seguintes contagens.

| Célula | Criações confirmadas / 9 | MATCHED / 9 | Resultado do oráculo |
|---|---:|---:|---|
| binding | 8 | 8 | FAILED |
| C1-C2 | 9 | 9 | FAILED |
| C1-C3 | 9 | 8 | FAILED |
| C1-C4 | 8 | 8 | FAILED |
| C1-C5 | 9 | 9 | PASSED |
| C1-C6 | 9 | 9 | FAILED |
| rotate-C1 | 9 | 9 | FAILED |
| rotate-C2 | 9 | 9 | FAILED |
| rotate-C3 | 9 | 9 | FAILED |

SHA-256 do relatório da quinta execução: `962ca262a40d4fc11fe4b8944558019ccf8b6f0799a3147e786a1ce4bbc6edd4`. A contraprova isolada da célula C1→C5, aprovada, saiu com código 1 ao retirar o grupo TLS observado pelo custodiante.

Na rodada focada seguinte (`s408-r6-focused-binding`), as nove ordens chegaram a `MATCHED`. O verificador reprovou a tentativa SOAP 4 porque exigia uma emissão anterior com bytes preparados. O diário da mesma operação mostra a reserva 2 interrompida antes da preparação, a consulta 3 com ausência assinada e a tentativa 4 com a autorização dessa consulta. A correção distingue reserva prévia de comando preparado. A prova continua obrigatória quando uma tentativa declara autorização ou se prepara um segundo comando, com validação de identidade, hash, uso único e validade. O replay da trilha preservada passou. Na candidata corrigida passaram 26 testes focados (3,067 s, zero skips), incluindo o caso positivo e o caso de autorização sem reserva anterior.

A repetição integrada de binding em `s408-r7/focused` passou com 9/9 ordens conciliadas e zero skips. Na sequência, a primeira rodada com a correção de transporte completou as 17 conciliações do cenário sob perda (`s408-r7/loaded`), mas o verificador reprovou as cópias iniciais da política. Cada bootstrap v1 havia lido o seu próprio horário de instalação. Os dois documentos v2 coincidiam. A preparação seguinte usa um mesmo instante lido no PostgreSQL para instalar a política inicial nos dois extremos. O verificador conserva a comparação integral dos documentos. A mesma trilha revelou comandos concorrentes com recibo remoto e sem resposta local durante o incidente. Para distinguir esses casos, o peer passou a registrar o hash, a identidade e a autenticação do pedido ao sair da transação que o confirmou. O verificador exige correspondência com o diário e o recibo, uma consulta posterior confirmada em v2 e ausência de outro comando para a mesma operação.

A rodada `s408-loaded-827b72f0` passou com PostgreSQL e TLS reais. As 16 ordens concorrentes e a operação-alvo completaram as 17 conciliações, com 34 lançamentos e 0 skips. Os dois pares confirmaram a perda de resposta após commit e a recuperação da operação-alvo por consulta v2 após reinício. SHA-256 do relatório: `38811fbcc22dfb52ad3a034c62bbb7640da2b8b67948b38226b12d7b5d561ea0`.

Na matriz r8, o primeiro cenário não teve tráfego SOAP antes da ativação: a primeira admissão do administrador aconteceu 3,42 s depois de A. A ausência do testemunho reprovou a célula. A carga anterior começava 22,5 s antes de A; no protocolo ajustado, começa 42,5 s antes. A duração aumenta de 45 para 65 s mantendo a cadência, os dois clientes, o prazo de drenagem e a exigência bilateral em todos os enlaces. Os resultados antigos conservam as nove ofertas originais.

A primeira execução com 13 ofertas teve 13/13 conciliações no binding. Em C1→C2 a plataforma persistiu as 13 ordens, mas o cliente não recebeu a confirmação de uma delas dentro do limite de 12 s do processo de carga. A medição incluía criação e remoção de um contêiner Compose por oferta e por passo do calendário. A célula reprovou. Na execução seguinte o gestor e o runner permanecem em dois contêineres da própria célula. Cada oferta ainda abre um processo do cliente e uma conexão TLS próprios; o calendário ainda usa o comando normal de simulação. A taxa, o número de ordens, o limite do cliente e o prazo da drenagem financeira foram mantidos.

Na captura r10, C1→C2 e C1→C3 passaram com o gestor e o runner residentes. Em binding, o coletor preservou a trilha, mas o verificador inicial procurou `attemptId` no evento `WORK/EMISSION_POLICY_CHANGED`. No worker de custódia, a falha ao preparar o primeiro envio de uma ordem pendente reverte a reserva na mesma transação. O evento antecedeu a primeira tentativa durável da operação, um envio v2 confirmado. A revisão independente verificou esse caminho e reprovou alterações no código de erro, no ID da tentativa e no horário. O replay do binding original passou. Para evitar repetir capturas idênticas, `matrix.py --replay` verifica os hashes originais das trilhas, revisão e hash dos fontes, imagens, política por célula, identificadores distintos, parâmetros de carga e presença das nove células. Um controle com apenas três células retornou 1 e listou as seis ausentes. Os resultados originais de captura são mantidos no relatório consolidado.

Uma captura de C1→C5 retornou 1 antes de iniciar o PostgreSQL. O registro de imagens respondeu `Bad Gateway` à consulta do digest fixado; essa execução não gerou tráfego financeiro e não serve para aceite.

A repetição de C1→C5 passou. As nove células r10 produziram trilhas com a mesma revisão e o mesmo hash de fontes. As execuções separadas reconstruíram as imagens e registraram IDs Docker diferentes. O consolidado rejeitou a combinação em C1→C4 com `mixed capture inputs`. A rodada r11 foi iniciada em um único processo para que as nove células usem as mesmas imagens. Em rotate-C1, o recibo SOAP nativo identifica a mensagem por seu hash e não carrega o ID da operação. O verificador vincula o hash ao diário e ao evento autenticado que contém esse ID.

O revisor independente aprovou o caso SOAP de rotate-C1 com 13 operações e uma resposta interrompida. Em cópias da trilha, o oráculo reprovou cinco mutações: ID explícito divergente no recibo, operação divergente no registro autenticado e alteração isolada de cada um dos três hashes. Na candidata r11, a descoberta completa do oráculo passou nos 26 testes em 5,160 s no runtime Linux/amd64, sem skips. O Python do host não tinha `jsonschema` e o primeiro bind mount de Downloads foi recusado pelo daemon. A execução aprovada usou o checkout em /private/tmp montado para leitura na imagem da plataforma.

Na r11 passaram binding e C1→C2/C3/C4/C5, cada qual com 13/13 ordens e zero skips. Em C1→C6 o gerador ofertou e enviou 13 ordens, mas a oferta `synthetic-408-8` falhou: as duas leituras locais da política em `runtime.connect` ficaram em lados diferentes da ativação, antes do handshake e do envio HTTP. A chamada recusou o grupo e o cliente não recebeu uma sessão para enviar a ordem. As outras 12 chegaram ao fim. A falha não foi um vencimento da drenagem: ainda restavam 28,46 s. A rodada retornou 1 e interrompeu a matriz. O runner passou a conservar o diagnóstico do oráculo e a executar também as células independentes restantes em caso de reprovação.

O teste determinístico reproduziu a recusa da r11 durante a inicialização do OpenSSL. A correção seleciona a política dinâmica uma vez antes da construção do contexto TLS. A validação de grupo explícito, a revisão após o handshake e a admissão HTTP continuam ativas. Passaram os 12 testes de grupos, reutilização e recusa. A revisão independente reprovou grupo anterior, oferta inválida e drenagem tardia. Com falha injetada na primeira célula, a matriz percorreu as nove e retornou 1.

Na r12, C1→C6 passou com 13/13 ordens. Em binding, o gerador ofertou 13, enviou 12 e recebeu três confirmações em até 12 s. Nove processos expiraram e a fila descartou uma oferta. A plataforma persistiu as 12 ordens enviadas. Registrou nove escritas de resposta completas e três timeouts TLS durante a escrita. Nas respostas escritas, o tempo mediano do servidor subiu de 2,31 s na r11 para 6,51 s. A trilha não isola o tempo de conexão ou consulta ao PostgreSQL. O prazo e a taxa da matriz foram mantidos.

Na mesma rodada, C1→C3 teve 13/13 ordens, mas faltou identificar uma recusa de cabeçalhos no administrador. A plataforma completou a escrita SOAP v1 4,531 ms antes de A. O servidor recusou a admissão depois de A. A consulta v2 recebeu ausência autenticada e autorizou uma reemissão. A trilha original continuou reprovada porque faltavam as versões e o ID da conexão na recusa. A sonda subsequente observa a guarda no servidor e o estado de leitura do corpo e escrita da resposta. Exige uma única escrita cliente compatível na mesma conexão autenticada, a consulta de ausência e a reemissão com a autorização correspondente. A revisão repetiu a falha antes da correção e confirmou a recusa dos controles de porta, tamanho, ambiguidade, hash e autorização. O corpo recusado não foi verificado pelo servidor.

A matriz r12 terminou com seis células aprovadas e três reprovadas, sem skips. Em rotate-C3, a ordem `synthetic-408-8` perdeu a conexão ao ler a resposta ao CREATE. O servidor registrou a recusa da admissão após A. A gestora não recebeu o UUID e a plataforma persistiu 12 das 13 ordens. A consulta de estado exige `operationId` na rota e no envelope. O contrato permite repetir o POST da mesma boleta e identidade lógica, mas a regra de migração exige consultar a mensagem pendente antes da reemissão. Nessa revisão ainda faltava definir como a gestora recuperaria uma criação cujo UUID desconhece. A observação privada do servidor não é prova de ausência para o cliente. Veja [contrato da gestora](../../../contracts/openapi/platform.yaml), [binding v2](../../../contracts/v2/rest.yaml) e [SPEC, migração, item 5](../../../SPEC.md#migração-e-rotação).

O verificador recusou usar o binding reprovado como fonte de contraprova. Com a trilha nominal aprovada de C1→C6, a retirada do grupo TLS observado pelo custodiante retornou 1 com o diagnóstico esperado. A repetição persistente do gate S4-07 na mesma candidata terminou com saída 0 e zero skips (`s407-activation-87db630a`), com um débito, um crédito, um snapshot e conciliação.

### Regressão e falhas controladas na candidata r12

| Comando no checkout r12 | Observação | Saída |
|---|---|---:|
| `python3 -B deploy/platform/verify_loaded_recovery.py --output "$RUN/loaded"` | 17 ofertas, 17 liquidações, 17 conciliações, 34 lançamentos. REST e SOAP recuperaram a resposta perdida após commit por consulta v2. | 0 |
| `python3 -B deploy/platform/verify_activation_absence.py` | Interrupção pré-escrita, consulta de ausência v2 e autorização de uso único nos dois destinos. | 0 |
| `python3 -B scripts/verify-sprint4/control_edges.py` | Controles de borda isolados aprovados. | 0 |
| `python3 -B deploy/platform/verify_activation_errors.py --report "$RUN/errors.json"` | Três erros autenticados durante a ativação e zero efeitos financeiros. | 0 |
| `python3 -B scripts/verify-sprint4/matrix.py --counterproof "$RUN/matrix/C1-C6-trace.json" --output "$RUN/negative-c6"` | Reprovou por falta do grupo TLS observado pelo custodiante. | 1 |
| `python3 -B scripts/verify-sprint3/verify.py --seed 1470515329 --rfc9964 "$RFC9964" --report "$RUN/regression.json"` | Oito células nominais, vetores e sete suítes C1 aprovados em 2330 s. Zero skips. | 0 |
| `python3 -B scripts/verify-sprint3/verify.py --counterproof --report "$RUN/reg-negative.json"` | C1-REST reprovou pela retirada do grupo TLS observado. | 1 |

SHA-256 da regressão nominal: `ccd3c8995c6d2b6d97c45adf13ba5f9be5f033db7a058f4914d8bd13a34fd31a`. Contraprova S3: `4ff54a16eee1c6e08700d79f482354bc2951c1c1f1035c728ddd4e2d64c53bc5`. Cenário sob perda e carga: `80c28418c9d8c5b425c738d67b1935a4e52d50050ad59a9087848d6d7ff2defd`. Os resultados funcionais foram coletados em host compartilhado. O piloto continua sem ambiente reservado e a repetição limpa depende do protocolo do piloto.

### Matriz r14 com o replay idempotente

C1→C3 e a rotação C3 passaram com 13/13 ordens na candidata do gate de criação. Também passaram C1→C5, C1→C6 e as rotações C1 e C2. Três células reprovaram, zero skips. SHA-256 do relatório da matriz: `cef3a84252022c6c1d5ec67ad80c28d46645bf3453fa1ff06af4f3e00386389e`.

- **Binding.** Houve 13/13 operações. Uma consulta independente de conciliação chegou ao administrador, que persistiu um recibo HTTP 400, mas a ativação interrompeu a assinatura da resposta. O verificador buscava o ID da consulta no diário de publicação. A trilha antiga também omitia o código, a correlação e o indicador de retentativa do resultado SOAP durável. A correção coleta esses campos e exige o pedido autenticado, o resultado NOT_FOUND persistido no servidor, nenhuma resposta escrita e nova consulta v2 com resposta autenticada e conciliação. A gestora e os workers não usam as leituras do verificador. A trilha r14 original continua reprovada.
- **C1→C2.** A gestora já tinha uma sessão v2 enquanto ainda preparava sua primeira oferta sob v1. A ordem parou antes de construir e assinar o envelope. A correção verifica a política atual, a identidade do par e o grupo da sessão antes de assinar o primeiro CREATE.
- **C1→C4.** As 13 ordens foram persistidas. O cliente da última oferta excedeu o prazo de 12 s e houve 12 confirmações. A plataforma levou 8,4 s na última resposta. Nas ofertas confirmadas, a medição do processo deixou aproximadamente 2 s por oferta para o lançamento, transporte de saída do processo e coleta do resultado pelo driver. A rodada seguinte inicia os intérpretes antes de agendar a ativação. Cada processo aguarda a identidade da ordem em stdin; a política, a conexão e o envio ocorrem depois da oferta. Permanecem duas vagas de envio, 13 ofertas a 0,2/s, 12 s para cada despacho e 90 s de drenagem. O teste de despacho com operação substituída concluiu 13/13 com 13 processos distintos e atraso máximo de chegada de 5,04 ms.

### Matriz r15 e diagnóstico de C1→C5

Oito das nove células passaram, incluindo binding, C1→C2 e C1→C4. Em C1→C2, a carga nominal também exercitou a recuperação de CREATE. Todas as células receberam as 13 ordens. Na célula C1→C5, o oráculo reprovou um timeout no administrador antes da admissão HTTP. A conciliação registrou, do lado cliente, a interrupção de uma tentativa antes de escrever. O registro do servidor tinha a porta e o ponto da falha, mas omitira os contadores, as identidades e os instantes do fechamento. Essa trilha continua reprovada. SHA-256 do relatório da r15: `165bd683a3dc071d1f28e1d733612caf972dbc7c809232129bf99524b2b10fc5`.

Em socket mTLS isolado, a sonda reproduziu o vencimento da leitura após o fechamento do descritor pelo dreno da política. O novo coletor registra os estados da conexão, os contadores e o instante monotônico do fechamento. O oráculo exige correspondência das duas pontas, zero tráfego de aplicação, descritor fechado antes do prazo e leitura subsequente sob v2 com conciliação. Controles alterando o fechamento para 500 ms antes de iniciar a leitura ou 500 ms depois do prazo reprovam. Esses controles exercitam o verificador e não completam a matriz.

### Drenagem financeira na r16

A matriz usou os mesmos limites de chegada e drenagem. C1→C5 passou. Em rotate-C3, o gerador obteve confirmação das 13 ordens, sem descarte, timeout do cliente ou atraso na oferta acima do limite. No extrato final havia 13 operações `MATCHED`, mas a observação de drenagem terminou 0,777 s além do prazo de 90 s. A célula reprovou; o snapshot posterior não prova uma conclusão dentro do prazo. SHA-256 do relatório r16: `de9ecc5be9b3ffebbe5a18cbcfdd731af75318cffb2453df361299ef3debce3e`.

Para a última ordem, o worker de conciliação recebeu ausência autenticada às 19:37:34,253456 UTC. A publicação foi confirmada às 19:37:34,677265 UTC. No relógio monotônico do worker, decorreram 16,975 s até começar a medição da consulta seguinte e 19,674 s até concluir a conciliação. O [reagendamento após confirmação](../../adr/0002-formatos-migracao.md#agendamento-de-conciliação-após-confirmação-da-publicação-s4-08) preserva o intervalo de 16 s se a nova leitura independente ainda indicar ausência. O teste `tests/platform/reconciliation_wakeup.py` exercitou transações concorrentes com o papel `platform`, migrations 001–010 e PostgreSQL 17.7. Passaram os controles das duas ordens de commit, rollback, ACK duplicado, bloqueio preservado e ausência repetida.
