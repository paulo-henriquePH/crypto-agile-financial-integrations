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

# Sprint 3 — matriz integrada e regressão (S3-08)

Mesmos pré-requisitos. Obtenha o texto oficial da RFC 9964 do RFC Editor (`https://www.rfc-editor.org/rfc/rfc9964.txt`) fora do checkout; o verificador confere o SHA-256 `8c42035b948301b197d431de8b3f40019bdaa3bb40150dc523306923948f34cf`.

```sh
python3 -B scripts/verify-sprint3/verify.py --rfc9964 "${TMPDIR:-/tmp}/rfc9964.txt" --report "${TMPDIR:-/tmp}/cafi-s3-08.json"
python3 -B scripts/verify-sprint3/verify.py --counterproof --report "${TMPDIR:-/tmp}/cafi-s3-08-counterproof.json"
```

A rodada nominal reconstrói as imagens `:migration`, executa os testes unitários focados (`test_static_policy`, `test_boundary`, `test_tls_groups`, `test_metrics` na imagem de transporte e `test_standard_signatures` no par) exigindo zero skips, os vetores (versões, contratos e RFC 9964 oficial), o dicionário e as primitivas da S3-07. Em seguida roda **C1–C6 REST e C1/C4 SOAP** em ordem sorteada (`--seed` fixa; sem ele a semente é gerada e registrada), cada célula com projeto Compose e volumes novos e timeout finito por comando. Por célula e enlace, valida as medidas (S3-07), um único regime efetivo por enlace, os negativos DUAL e o desfecho financeiro; classifica C2/C3/C5/C6 SOAP como `compatibility-blocked` com o testemunho observado em C1/C4, sem medir nem imputar. Por fim roda a regressão C1 da S2-15 (`scripts/verify-sprint2/verify.py`, sete suítes) e confere que o checkout e as entradas não mudaram.

A **contraprova** roda só C1-REST e remove o grupo TLS observado de um registro aceito do listener; ela deve terminar com saída 1. O relatório nominal e o da contraprova são arquivos distintos.

Saída 0 apenas com tudo aprovado e zero skips. **Limites:** verificação funcional sintética; sob emulação amd64 os tempos não são de referência e os segmentos TCP ficam indisponíveis; nenhuma estatística comparativa.
