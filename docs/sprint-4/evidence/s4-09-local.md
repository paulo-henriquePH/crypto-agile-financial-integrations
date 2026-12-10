# S4-09 — execução offline do piloto

Se as sondas locais excederem o RTT-alvo, meça alternativas antes da coleta e registre o atraso escolhido por sentido com `prepare --netem-20-ms` e `--netem-80-ms`. O manifesto conserva o atraso inicial e o limite de oito tentativas de qualificação antes da oferta. Se a mediana das cinco sondas sair da faixa, a próxima tentativa usa o ponto médio entre atrasos que ficaram abaixo e acima do alvo. Enquanto faltar um desses limites, ajusta cada sentido por metade do erro observado. O relatório registra todas as sondas e os atrasos aplicados. Os alvos e as tolerâncias permanecem em 20 ± 2 ms e 80 ± 8 ms.

Para rodar offline, instale e confira as imagens locais antes de desligar a rede do host Linux. Exporte `CAFI_POSTGRES_PULL_POLICY=never` ao executar o piloto e a repetição. O Compose continua exigindo a imagem PostgreSQL fixada pelo digest.

## Ensaio offline no OrbStack em 9 de dezembro de 2026

A máquina `cafi-piloto` usou Ubuntu 24.04 ARM64, Docker 29.1.3 e Compose 2.40.3. O cgroup limitava a máquina a quatro CPUs e 8 GiB, com acesso ao conjunto de CPUs compartilhado `0–11`. As imagens financeiras eram amd64. As dependências foram instaladas previamente e a interface externa da máquina ficou desligada durante os ensaios. A sonda em TCP retornou 256 bytes de `TCP_INFO` e `prepare` validou 37 manifestos. A última preparação ficou em `/var/tmp/cafi-s409-preflight-r3`, com SHA-256 de `suite.json` igual a `c20e33c9c378f12e9756e1e36cd20f5e71f320cb2343b6be5fcd4ff253e0fbbf`. Esses manifestos ainda não são parâmetros congelados.

Os três ensaios executaram subconjuntos dos manifestos com `python3 -B -m bench.pilot run --suite <manifestos-do-ensaio> --replay --short-replay --output <diretório-novo>`. Todos retornaram 1. SOAP a 80 ms e o handshake C1 passaram nos respectivos ensaios. O REST a 20 ms registrou medianas de 25,0 ms e 23,0 ms, fora da tolerância de 2 ms. O ajuste da política de pull permitiu inicializar PostgreSQL 17.7 offline. Na rotação financeira, a primeira coleta que alcançou o banco confirmou 2 de 13 ofertas. A coleta com processos da gestora preparados confirmou 7 de 13, com seis falhas de envio. O oráculo recusou as duas trilhas. O sumário do último ensaio ficou em `/var/tmp/cafi-s409-smoke-r3/summary.json`, SHA-256 `e8597012ba44d14039de1e0dffb995efc64deb0ff649d497b1e0ea419346a6a0`.

Houve limitação de CPU no cgroup da máquina durante a carga financeira, e contêineres de outros projetos continuavam rodando no mesmo host. A S4-09 segue em aberto. Reserve a janela de coleta, valide o perfil de 20 ms e repita os controles antes de congelar o protocolo.

### Repetição focada com limite de 10 CPUs

A máquina `cafi-piloto-cpu` recebeu os pacotes e as imagens da máquina anterior por cópia local e executou o ensaio com a interface externa desligada. A preparação usou 10 CPUs, 12 GiB de limite da máquina e `--cpus 0-9 --memory 8g --netem-20-ms 9 --runs 3 --seed 409`. O conjunto completo de 37 manifestos ficou em `/var/tmp/cafi-s409-10cpu-manifests`. SHA-256 de `suite.json` `02c6f11179f26495181fd5b278792e666adb39b19f1a1d5a1182f28fc12f6504`.

Na primeira tentativa, o PostgreSQL subiu, mas o usuário do banco no contêiner não conseguiu ler o script montado a partir da cópia local. Após restaurar a leitura dos arquivos de código dessa cópia, o ensaio focado saiu com código 0. O REST persistente a 20 ms registrou mediana de 20,7 ms. A rotação C1 confirmou as 13 ofertas, o oráculo financeiro aprovou a trilha e o verificador pareou 77 intervalos de coleta sem problemas. O comando usou um subconjunto de dois manifestos e uma repetição de cada. SHA-256 de `/var/tmp/cafi-s409-10cpu-smoke-r2/summary.json` `1acc1022501adc60b206ebf96452ebaa10f0751b8df918bdc974f8319882b582`.

O ensaio confirma as correções para os dois cenários que falharam. O piloto completo ainda exige uma janela reservada. Os contêineres de outros projetos continuam no ambiente compartilhado do Mac.

### Rodadas integrais e correções do coletor

Nas rodadas integrais, os contêineres de outros projetos no mesmo host foram pausados, e a interface externa da máquina ficou desligada.

- Na primeira rodada, a rotação conciliou as 13 ordens. O dreno fechou a conexão da gestora entre o fim da resposta e a leitura final dos contadores. O coletor recebeu `error:OSError` no snapshot e tentou calcular um intervalo com contador ausente. A correção captura os contadores ao terminar a troca, enquanto a admissão ainda está ativa. Se uma fonte estiver ausente, o verificador registra a falha e rejeita a amostra. O replay da trilha antiga continuou registrando a fonte ausente. Os sete testes de TLS persistente passaram, incluindo o teste que força o dreno durante a medição.
- Na segunda rodada, a rotação passou com os contadores finais. Uma célula SOAP com alvo de 80 ms mediu mediana de 90,1 ms, acima da tolerância de 8 ms. As rodadas seguintes conservaram o alvo e passaram a ajustar o atraso inicial de 80 ms.
- O alvo de 20 ms também mostrou variabilidade no ambiente virtualizado. As rodadas intermediárias preservaram medições de 22,3 ms na qualificação de uma célula e, em outra célula, medianas de 22,9 ms, 22,3 ms e 17,4 ms em três tentativas. A qualificação passou a registrar cada tentativa separadamente e a usar um intervalo de busca antes de oferecer a carga. A tolerância permaneceu em 2 ms.

## Repetição independente S4-10

Depois do aceite da S4-09, outra pessoa executa os comandos abaixo em um checkout limpo da candidata, no ambiente registrado pelo piloto. Use um diretório novo fora do checkout para os resultados e mantenha o conjunto de manifestos congelado em `/var/tmp/cafi-s409-manifestos`.

```sh
git rev-parse HEAD
git status --porcelain
RUN=$(mktemp -d /var/tmp/cafi-s410.XXXXXX)

python3 -B scripts/verify-sprint4/matrix.py --seed 408 --output "$RUN/matrix"
python3 -B scripts/verify-sprint4/matrix.py \
  --counterproof "$RUN/matrix/binding-trace.json" --output "$RUN/negative"
python3 -B -m bench.pilot run --suite /var/tmp/cafi-s409-manifestos \
  --replay --short-replay --output "$RUN/collect"
```

A matriz deve sair com código 0 e zero skips. Confira que a contraprova sai com código 1 pelo diagnóstico do grupo TLS observado ausente. A coleta curta deve sair com código 0 e registrar uma repetição válida por cenário. Preserve revisão, ambiente, saídas, falhas e hashes dos relatórios. Registre qualquer diferença em relação ao piloto antes de aprovar a repetição.



Na rotação da r6, a trilha observou 24 bytes confirmados além da leitura do servidor depois que o cliente encerrou o canal. O servidor havia parado antes de assinar e registrou zero chamadas de envio e zero bytes de resposta. O verificador corrigido aprovou a mesma trilha, com 71 intervalos pareados. O controle que alterou o contador de entrada continuou reprovando.

Na r7, o verificador recusou `REGISTER_OPERATION` no enlace com o administrador. A escrita da resposta v1 começou 29,101 ms após A. A migração 011 passou a registrar o próximo limite de emissão na mesma leitura que seleciona a política. O emissor confere esse limite após receber a resposta do banco. A trilha da r7 continua reprovada.

## Aceite do piloto completo

Em 10 de dezembro de 2026 UTC, a rodada r8 executou os 37 cenários, três vezes cada, em Ubuntu 24.04 ARM64 no OrbStack, Docker 29.1.3, Compose 2.40.3, PostgreSQL 17.7 e imagens amd64. A máquina teve limite de 10 CPUs e 12 GiB, com 8 GiB para os pares. A interface externa permaneceu desligada. Os contêineres de outros projetos no host ficaram pausados durante a rodada. As bibliotecas e os IDs de imagem estão nos [manifestos congelados](../pilot-manifests/suite.json). A revisão de partida foi `2194b77f51b493577eb2285790d8de6940e0f2fa`, com as alterações da candidata.

```sh
export CAFI_POSTGRES_PULL_POLICY=never DOCKER_DEFAULT_PLATFORM=linux/amd64
python3 -B -m bench.pilot prepare --cpus 0-9 --memory 8g --netem-20-ms 7 \
  --netem-80-ms 37 --frequency-policy hypervisor-managed --runs 3 --seed 409 \
  --output /var/tmp/cafi-s409-r8-manifests
python3 -B -m bench.pilot run --suite /var/tmp/cafi-s409-r8-manifests \
  --output /var/tmp/cafi-s409-full-r8
```

Foram 96 execuções de operações equivalentes, seis handshakes, seis financeiras e três de primitivas. As seis execuções financeiras ofereceram e confirmaram 78 ordens. Todas drenaram no prazo. O sumário original retornou 1 porque dois casos financeiros reprovaram no verificador. SHA-256 `86070710832411cbb82336d4fe40278aa81c6f1ce2bb08a1f7a023fa702351fb`.

Na rotação C1, o registro do administrador confirmou o commit, mas a resposta foi interrompida. O verificador agora distingue a confirmação direta da recuperação comprovada por consulta v2 e exige vínculo com a intenção e o snapshot. Na migração C4, o custodiante recusou o cabeçalho de uma consulta antiga depois da ativação, antes de ler o corpo. O verificador agora exige pareamento com o último intercâmbio autenticado daquele socket, ausência de resposta, tentativa local registrada e projeção subsequente por consulta v2. A auditoria conferiu os hashes do relatório original, reavaliou as seis trilhas financeiras e reaplicou a verificação das fontes, preservando as outras 105 execuções. Todas as 111 passaram e houve zero skips. SHA-256 do relatório de auditoria `0160f0637715a9054ddd19d5bfabb5c90b633b4550374861b0c3b01539c58478`.

O manifesto da coleta teve SHA-256 `747562e37eeebf8534747ba1fdbe8a3a30b82da61403efe94e528d400fec8014`. O manifesto congelado para repetição tem SHA-256 `f13d65adee49528b2968d233c6f9416b5bca9993aeb46507b4a4e3f0f1c91d36`. Os 37 arquivos por cenário são idênticos byte a byte. Só mudou o fingerprint do verificador offline no arquivo de conjunto. Os 44 testes focados do oráculo e os 33 testes de política, transporte persistente e contratos passaram em contêineres offline, com zero skips.

### Decisões de protocolo

- **Rede.** As medianas observadas ficaram em 0,037–0,069 ms, 18,0–21,7 ms e 72,5–87,6 ms. A qualificação precisou ajustar o atraso em duas execuções de 20 ms e oito de 80 ms. Fixar o ponto de partida em 7 e 37 ms por sentido neste host e preservar a qualificação e tolerâncias de 2 e 8 ms.
- **Carga.** A rampa de 2/s para 8/s e as 13 ordens por execução financeira permitiram verificar contabilidade de oferta, fila e drenagem com a carga planejada. Não se identificou o ponto de saturação com esses patamares. Manter a rampa para reproduzir o piloto e ampliar a faixa na caracterização de capacidade antes de estimar vazão máxima.
- **Amostragem.** Manter as três repetições curtas para calibração e os valores de partida da Sprint 5 de 30 repetições por cenário, 10 mil primitivas, mil handshakes e 5 mil ciclos após aquecimento. Cinco séries ultrapassaram 15% de desvio relativo máximo entre medianas: REST C5 persistente (56,2%), primitivas C1 (23,4%), handshake C4 (40,3%), SOAP C1 persistente (33,4%) e SOAP C4 persistente (62,1%). Repetir a verificação de estabilidade com a amostragem da Sprint 5 antes de usar essas séries em comparações. Os tempos do piloto descrevem este ambiente virtualizado.
- **Fontes.** A máquina forneceu `TCP_INFO` do kernel. As seis trilhas financeiras passaram na verificação de bytes TLS pareados. A ordem pseudoaleatória, as repetições, a revisão do código, os limites de recursos e os IDs de imagem ficaram registrados. A S4-10 repete o roteiro em checkout limpo.

O fingerprint original `38f850405423ff967cc34a826e53ddf1bf5306bf6c6c008e65dd783203b1dd5f` foi reproduzido ao restaurar os quatro arquivos de verificação da captura. O fingerprint auditado é `7624ac6870bacd0486238c0db568342d591276cba0e4be8d32598991ba369fbd`. A diferença está em `financial_trace.py`, `interrupted_response.py`, `refused_headers.py` e `test_interrupted_reconciliation.py`, todos em `scripts/verify-sprint4/`. A revisão independente conferiu os 1.216 hashes da captura e confirmou que alterações deliberadas de identidade, cronologia, recibo ou bytes de resposta continuam reprovando.

## Preparação local de 9 de dezembro de 2026

Na base `2194b77f51b493577eb2285790d8de6940e0f2fa`, com as alterações locais do piloto, o comando de testes focados do [roteiro](../../../bench/PILOTO.md) passou em 22 testes com saída 0 e zero skips. SHA-256 do log `5f560be48e669de43a79a0c8a68a0b82b1cda3246526a0159f1c1d0f0df5aa51`.

O comando `prepare` do [roteiro](../../../bench/PILOTO.md) foi executado no macOS ARM64, com saída em `/tmp/cafi-s4-local-run/s409-r17-manifestos`. Retornou 1 antes de criar o diretório. O driver requer acesso local ao namespace de rede do daemon Linux para aplicar e medir o atraso. O único daemon acessível era o do OrbStack, compartilhado com outros projetos. A S4-09 segue sem medição, manifesto de execução ou parâmetros congelados. SHA-256 do log de preparação `67f0b4e8a2f0be00c777cd2978ea39f2e6a58194cd7f298acbff51010a63a7ca`.
