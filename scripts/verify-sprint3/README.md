# Sprint 3 — medidas (S3-07)

Execute na raiz de um checkout confiável, com Git, Python ≥ 3.10, Docker Engine em modo Linux `amd64` (no macOS Apple Silicon, por emulação do Docker Desktop) e Compose v2.24.4+. Prepare `cafi-transport:s2-03` conforme [S2-03](../../spikes/s2-03/README.md). PowerShell não é necessário. Não rode outro verificador Compose ao mesmo tempo: as tags locais de imagens são compartilhadas. Mantenha relatórios fora do checkout.

```sh
python3 -B scripts/verify-sprint3/measures.py --report "${TMPDIR:-/tmp}/cafi-s3-07-measures.json"
```

O comando reconstrói as imagens `:migration`, lê o dicionário de medidas **dentro da imagem** e o compara com o checkout, executa `python -m c1.metrics primitives` (geração de chave, assinatura e verificação ECDSA P-256 e ML-DSA-65 fora do fluxo, sem rede) e roda duas células reais, cada uma com projeto Compose e volumes novos:

- **C6-REST** (JWS DUAL, X25519MLKEM768): criação/consulta e submissão/consulta, com os negativos da S3-05;
- **C4-SOAP** (WS-Security ECDSA, X25519MLKEM768, REST ES256): registro, consulta, Fault e negativos da S3-06.

Para cada linha de log com `metrics` (listeners, workers e recusas sem resposta assinada), confere unidades e relógio, nomes do dicionário, soma dos segmentos exclusivos, contadores TLS/TCP, recursos do processo, política local, mecanismos observados e larguras de assinatura contra a célula exigida. Pareia cada tentativa de worker com o registro do listener da mesma conexão (portas, bytes TLS, corpos HTTP e assinaturas, medidos de forma independente nas duas pontas). Exige ao menos uma amostra de sucesso e uma de recusa por protocolo. Por fim, **induz** uma discrepância (grupo exigido invertido; testemunho TLS removido) e exige que o verificador marque a execução como inválida.

Saída 0 só com tudo válido; em divergência, o relatório é gravado com `result: FAILED` e os problemas conservados, e a saída é 1. O dicionário está em [medidas](../../docs/sprint-3/medidas.md).

**Limites:** amostra funcional sintética. Não fixa amostragem, aquecimento, carga ou rede emulada, não estima sobrecarga e não publica estatísticas comparativas; isso pertence ao piloto e à coleta das Sprints 4/5. Em host com emulação amd64, os tempos absolutos não representam o ambiente de referência e `TCP_INFO` vem truncado: os segmentos TCP ficam `null` (`tcpInfo: unavailable`) e o relatório registra o limite em `limits`; os bytes TLS continuam medidos e pareados.
