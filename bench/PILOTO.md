# Piloto S4-09

Execute depois da aprovação da S4-08. Reserve o host ou a VM Linux do daemon Docker, fixe a CPU e a memória e interrompa a coleta se outra carga entrar na máquina. O processo que executa o roteiro precisa de acesso ao daemon local e de permissão para entrar no namespace de rede de seu contêiner descartável. O roteiro usa `tc` e `ping` nesse namespace. No host, instale Python com `jsonschema`, Git, Docker com Compose, `lscpu`, `nsenter`, `tc` e `ping`. A coleta usa o runtime da Sprint 3 e as imagens financeiras da candidata S4-08.

A partir da raiz da candidata, registre numa pasta nova a configuração do piloto. O exemplo reserva as CPUs 0–3 e 4 GiB para os pares de benchmark. Ajuste esses dois valores aos recursos reservados antes de congelar. O Compose financeiro usa a reserva inteira da VM. Indique a política de frequência efetivamente configurada no host. O roteiro também registra os governadores que o Linux expõe.

```sh
python3 -B -m bench.pilot prepare --cpus 0-3 --memory 4g \
  --frequency-policy performance --runs 3 --seed 409 \
  --output /var/tmp/cafi-s409-manifestos

python3 -B -m bench.pilot run --suite /var/tmp/cafi-s409-manifestos \
  --output /var/tmp/cafi-s409-piloto
```

`prepare` registra revisão, SHA-256 dos arquivos de execução, versões das bibliotecas e do Docker, IDs das imagens, hardware, memória e afinidade. Cada cenário tem manifesto próprio. Alterar um parâmetro exige preparar outro conjunto e registrar o motivo. `run` verifica os hashes e o ambiente, intercala as repetições com a semente registrada e guarda a ordem antes da primeira medição.

- **Primitivas.** OpenSSL mede geração, assinatura e verificação ECDSA e ML-DSA em nanossegundos. O piloto usa 100 iterações de aquecimento e pelo menos um segundo, seguidos de 100 amostras por mecanismo.
- **Handshake.** Duas pontas em processos distintos fazem mTLS 1.3 em TCP. A série troca quatro conexões de aquecimento e mede 24 conexões novas por grupo. Os contadores BIO nas duas pontas devem parear e o Linux deve fornecer os segmentos TCP.
- **Operação equivalente.** `BENCH_ECHO` usa 1.024 bytes sintéticos reproduzíveis pelo índice e pela semente. A resposta contém o ID e o SHA-256 dos mesmos dados em REST e SOAP. A mensagem e a resposta são assinadas com JWS ou WS-Security. O receptor verifica chave, assinatura, validade, contexto e correlação. A suíte cobre REST C1–C6, SOAP C1/C4, conexões novas e persistentes. Em C1 persistente, cruza RTT 0/20/80 ms com 1/8/32 clientes para os dois protocolos. A verificação de RTT usa cinco ecos locais antes da série. Após quatro operações de aquecimento, a taxa passa de 2/s por um segundo para 8/s por três segundos. Os controles assinados, adulterados, expirados e de outro contexto ficam em arquivo separado. Em cada sessão persistente o primeiro registro inclui o handshake e os demais reutilizam a sessão. Os bytes por troca vêm da diferença entre as leituras de início e fim.
- **Migração e rotação financeiras.** O controle instala C1→C4 com troca de grupo e C1→C1 com rotação de chaves. Cada repetição começa com um projeto Compose e um banco novos. O aquecimento financeiro tem zero ordens para o oráculo conseguir conciliar todas as ordens da base. A carga oferece 13 ordens, uma a cada cinco segundos. A ativação ocorre 42,5 segundos depois do início da oferta. O prazo de drenagem após a última chegada é de 90 segundos. O oráculo S4-08 confere ofertas, admissões, políticas, tentativas, recibos, liquidação e conciliação. A coleta também confere a origem dos contadores e o pareamento TLS por troca. Os dados financeiros são analisados separadamente dos pares de protocolo.

Para cada série, o gerador conserva horários de oferta, início e conclusão, estado final de cada ID, taxas oferecida/enviada e ocupação/atraso de fila. Os tamanhos são bytes. As medições brutas usam nanossegundos de relógio monotônico. As contagens TCP são atribuídas ao socket e CPU/RSS ao processo. A cada ordem, o gerador inicia o cliente em um contêiner da gestora já em execução. Sua latência vista pelo gerador inclui esse custo. Os tempos por camada vêm de dentro do processo.

O critério exploratório, fixado antes da coleta, compara a mediana de cada repetição com a mediana das três medianas independentes. Um desvio relativo máximo superior a 15% marca a série como instável. Falha de assinatura, conexão, fonte obrigatória, oferta ou drenagem invalida a repetição e conserva seu arquivo bruto. A decisão sobre o protocolo depende da análise das filas, da variabilidade e da instrumentação. Se o maior patamar não saturar, declare apenas um limite inferior da vazão sustentável e documente outro piloto para procurar o limite.

A saída contém o manifesto copiado, ordem, respostas do gerador, registros de ambas as pontas, intervalos de bytes, controles, medições de RTT e resultados do oráculo financeiro. `summary.json` guarda os hashes e resultados por cenário. Registre na evidência da S4-09 o hash do sumário, cada falha e a decisão sobre os parâmetros iniciais da Sprint 5 (30 repetições, 10 mil primitivas, mil handshakes, 5 mil ciclos e respectivos aquecimentos). O protocolo definitivo depende das observações reais.

Para repetir os mesmos manifestos a partir de um checkout limpo descendente, use `run --replay --short-replay` e outra pasta de saída. Esse modo repete uma vez cada cenário do manifesto. Sem `--short-replay`, todas as repetições são executadas. O roteiro verifica a ancestralidade e exige o mesmo hash dos arquivos executáveis e o mesmo ambiente. Testes focados dos protocolos e do planejamento podem rodar em um contêiner isolado, sem executar uma série de piloto.

```sh
docker run --rm --platform linux/amd64 --network none -v "$PWD:/work:ro" \
  -e PYTHONPATH=/work -w /work cafi-migration-peer:v2 python -B -m unittest \
  tests.c1.test_bench_echo bench.test_pilot bench.test_preparation tests.c1.test_standard_signatures
```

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

## Verificação local de 9 de dezembro de 2026

Na base `2194b77f51b493577eb2285790d8de6940e0f2fa`, com as alterações locais do piloto, o comando de teste acima passou em 22 testes com saída 0 e zero skips. SHA-256 do log `5f560be48e669de43a79a0c8a68a0b82b1cda3246526a0159f1c1d0f0df5aa51`.

O comando `prepare` acima foi executado no macOS ARM64, com saída em `/tmp/cafi-s4-local-run/s409-r17-manifestos`. Retornou 1 antes de criar o diretório. O driver requer acesso local ao namespace de rede do daemon Linux para aplicar e medir o atraso. O único daemon acessível era o OrbStack, com 22 contêineres de outros projetos em execução. A S4-09 segue sem medição, manifesto de execução ou parâmetros congelados. SHA-256 do log de preparação `67f0b4e8a2f0be00c777cd2978ea39f2e6a58194cd7f298acbff51010a63a7ca`.
