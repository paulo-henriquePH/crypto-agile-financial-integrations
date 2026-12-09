# Sprint 3 — dicionário de medidas (S3-07)

**Estado:** instrumentação funcional para o piloto da Sprint 4; **não** é benchmark nem fixa amostragem, aquecimento ou carga. A fonte única das definições é [`c1/metrics.py`](../../c1/metrics.py) (`python -m c1.metrics dictionary`); o teste `tests/c1/test_metrics.py` confere esta tabela contra o código.

## Registro por tentativa

Cada processo grava um objeto `metrics` (esquema `cafi-s3-07-measures/1`) na linha de log que já existia para o resultado assinado, ou em uma linha `event=exchange_refused` para a recusa sem resposta assinada. Nada é acrescentado a HTTP, JWS ou SOAP. Listeners fecham o registro ao responder; workers abrem um registro novo por tentativa e o fecham na linha do desfecho, de modo que preparo, envio, verificação da resposta e transação local ficam no mesmo registro.

- **Relógio:** `time.perf_counter_ns` (monotônico); valores sempre em **ns inteiros**. A coluna “unidade” indica a unidade de relato: **µs** para primitivas, canonicalização e serialização; **ms** para conexão, transporte, persistência e ciclo.
- **Segmentos exclusivos:** um segmento aninhado é descontado do pai. A soma dos segmentos de um registro não ultrapassa `totalNs`; a diferença é o trecho não segmentado (controle, autorização, lógica de domínio). Não somar percentis de segmentos para obter um percentil fim a fim.
- **Regime de conexão:** `new-connection-per-exchange` — cada troca abre TCP, TLS 1.3 completo (sem retomada, ticket ou 0-RTT) e um único POST HTTP/1.1.
- **Classes de troca:** criação e submissão são *aceitação*; `RegisterOperation` é *publicação*; consultas REST e `GetOperation` são *consulta*. A espera financeira (passos do relógio simulado do custodiante) nunca está dentro de um registro: ela ocorre entre tentativas distintas e não é latência.
- **Contexto:** `runId` (projeto Compose), protocolo, operação, `attemptId` dos workers, `messageId`/`correlationId` e `policyVersion` vêm da linha de log; `policy` (prevista, local), `observed` (TLS da sessão viva) e `mechanisms` (algoritmo, `keyId` e larguras efetivamente assinados/verificados) vêm do registro.

| Segmento | Camada | Unidade | Definição |
|---|---|---|---|
| `tcp.connect` | transporte | ms | `socket.create_connection` no cliente, antes de qualquer byte TLS. |
| `tls.context` | handshake | ms | `SSL_CTX` com grupo único, suíte, cadeia, chave TLS e controles de sessão. |
| `tls.handshake` | handshake | ms | `SSL_new`/`SSL_set_fd` até `SSL_connect`/`SSL_accept` e leitura OpenSSL da sessão viva. |
| `transport.write` | transporte | ms | `SSL_write_ex` de cabeçalho e corpo HTTP/1.1. |
| `transport.read` | transporte | ms | `SSL_read_ex` e framing h11 até o corpo completo, **incluindo a espera pelo par**; no servidor SOAP e nas consultas REST inclui o preparo do cliente com a conexão aberta. |
| `message.template` | serialização | µs | Análise do modelo local (envelope lógico v1) antes de emitir; custo da arquitetura, não do formato. |
| `message.parse` | serialização | µs | Desserialização, estrutura, esquemas e Base64 do corpo recebido; no v1 inclui o JCS do parser S2-02. |
| `message.canonicalize` | canonicalização | µs | JCS do documento e dos cabeçalhos JWS emitidos; Exclusive C14N do Body e de `SignedInfo` (inclusive no cálculo de admissão SOAP). |
| `message.serialize` | serialização | µs | Codificação final: JWS General JSON, árvore WS-Security e `etree.tostring`, ou `json.dumps` v1. |
| `key.load` | assinatura | µs | Leitura do PEM privado montado e conferência com a SPKI cadastrada. |
| `crypto.sign` | assinatura | µs | Uma assinatura EVP (contexto incluído), sem serialização. |
| `crypto.verify` | assinatura | µs | Uma verificação EVP, incluindo importação e `public_check` da SPKI cadastrada. |
| `persistence` | persistência | ms | Conexão/consulta de titularidade e transação PostgreSQL do efeito, recibo ou resposta verificada. |

| Tamanho | Definição |
|---|---|
| `http.bodySent` | Bytes do corpo HTTP escrito por esta ponta, sem cabeçalhos. |
| `http.bodyReceived` | Bytes do corpo HTTP lido por esta ponta, sem cabeçalhos. |
| `mechanisms.*.signatureBytes` | Largura bruta da assinatura no wire (ES256 e WS-Security 64 B; ML-DSA-65 3309 B; DER no v1). |
| `mechanisms.*.publicKeyBytes` | Bytes da SPKI DER cadastrada usada (P-256 91 B; ML-DSA-65 1974 B). |

## TLS e recursos

Fonte dos bytes e pacotes do handshake, decidida na S3-07: contadores do **próprio terminador** e do kernel, nunca de cabeçalho ou do par. Cada registro guarda `tls.handshake` (logo após o handshake) e `tls.final` (ao fechar o registro ou a conexão).

| Campo | Fonte |
|---|---|
| `bytesRead` | `BIO_number_read` do BIO de socket do `SSL`: bytes de registros TLS lidos, sem cabeçalhos TCP/IP. |
| `bytesWritten` | `BIO_number_written` do mesmo BIO. |
| `segmentsIn` | `TCP_INFO.tcpi_segs_in`: segmentos TCP recebidos, inclusive SYN/ACK. |
| `segmentsOut` | `TCP_INFO.tcpi_segs_out`: segmentos TCP enviados, inclusive SYN/ACK. |
| `tcpBytesReceived` | `TCP_INFO.tcpi_bytes_received`: carga TCP recebida pelo kernel (≥ `bytesRead`). |
| `tcpBytesAcked` | `TCP_INFO.tcpi_bytes_acked`: carga TCP confirmada pelo par (≤ `bytesWritten`). Desde S4-07, o coletor subtrai a leitura da mesma conexão TCP estabelecida antes da primeira escrita TLS. |
| `tcpInfo` | `kernel` quando `TCP_INFO` veio completo; `unavailable` quando não há estado TCP ou a estrutura veio truncada. |

“Pacotes” são segmentos TCP vistos pelo kernel do contêiner, não quadros capturados em rede. Em `socketpair()` (testes unitários) e sob emulação amd64 em modo usuário (Docker Desktop em Apple Silicon, que devolve `TCP_INFO` com 4 bytes), os quatro campos TCP ficam `null` e `tcpInfo` é `unavailable`: a ausência é registrada, nunca estimada. Os bytes TLS (`bytesRead`/`bytesWritten`) continuam medidos nas duas pontas. Uma execução que misture registros com e sem `TCP_INFO` é inválida; quando os segmentos estão indisponíveis, o relatório declara o limite.

| Processo | Fonte |
|---|---|
| `pid` | Processo que emitiu o registro. |
| `exchanges` | Registros fechados no processo até este (contagem de operações). |
| `uptimeNs` | Intervalo monotônico desde a importação do módulo no processo; com `exchanges`, forma o intervalo da contagem. |
| `cpuUserNs` | `getrusage(RUSAGE_SELF).ru_utime` do processo. |
| `cpuSystemNs` | `getrusage(RUSAGE_SELF).ru_stime` do processo. |
| `maxRssKiB` | `getrusage(RUSAGE_SELF).ru_maxrss` (KiB no Linux). |
| `rssKiB` | Memória residente de `/proc/self/statm` no fechamento. |

`threadCpuNs` é o tempo de CPU da thread que atendeu a tentativa (`time.thread_time_ns`), comparável a `totalNs` da mesma tentativa.

## Primitivas fora do fluxo

`python -m c1.metrics primitives --iterations N` gera chaves, assina e verifica uma mensagem fixa de 1024 B com ECDSA P-256 e ML-DSA-65 pelo binding EVP do laboratório, sem serialização nem arquivo de chave. A verificação é cronometrada sobre a chave pública já importada. Também relata SPKI, chave pública bruta e larguras de assinatura, para conferência com as especificações. É uma amostra funcional; aquecimento, número de iterações e ambiente controlado pertencem ao piloto.

## Validade de uma execução

O verificador [`scripts/verify-sprint3/measures.py`](../../scripts/verify-sprint3/measures.py) marca a execução **inválida** — e conserva a falha — se faltar ou divergir: nome fora do dicionário, valor negativo ou não inteiro, soma de segmentos acima do total, contadores TLS ausentes ou decrescentes, grupo/protocolo/suíte observados diferentes do exigido pela célula, política local diferente da prevista, algoritmos ou larguras de assinatura incompatíveis com o perfil, ou bytes que não coincidem entre o cliente e o servidor da mesma conexão.
