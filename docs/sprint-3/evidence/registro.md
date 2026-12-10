# Sprint 3 — registro de evidências

Registro técnico da sprint: revisões, comandos, ambientes, hashes e evidência por tarefa. O resumo para leitura está no [índice da sprint](../README.md).

## Encerramento da Sprint 3

- **Passou:** as oito células elegíveis (C1–C6 REST e C1/C4 SOAP) e as sete suítes de regressão C1 da S2-15. A execução nominal terminou com `PASSED`, saída 0 e zero skips. Em relatório separado, a contraprova detectou a ausência induzida do testemunho do grupo TLS e terminou com `FAILED` e saída 1, como esperado.
- **Ficou bloqueado:** SOAP pós-quântico e duplo (C2/C3/C5/C6 SOAP). A URI de ML-DSA do draft não foi aceita pelo SignXML nem pelo conector WS-Security. Os quatro casos são bloqueios de compatibilidade, não skips: não foram medidos, imputados nem substituídos pelo envelope v1.
- **Onde conferir:** [S3-08: resultados por célula, regressão e contraprova](s3-08.json), [S3-09: proveniência e limites](s3-09.json), [roteiro de reprodução](../../../scripts/verify-sprint3/README.md#sprint-3--matriz-integrada-e-regressão-s3-08) e [apresentação Reveal.js](../apresentacao/README.md) com [PDF dos slides](../apresentacao/resultados-sprint-3.pdf).

S3-08 e S3-09 documentam **a mesma rodada integrada**, feita em checkout limpo de `5404023`, com a árvore limpa antes e depois. Após a reescrita das mensagens de commit, os JSONs citam a revisão equivalente `a224d424bb7df5ef6556322f8364e1a76339ca34`, de árvore idêntica (`03128a50832492f1d63eccba6c976d252d94b070`). Os relatórios locais mantêm a revisão original e seus SHA-256 não mudaram.

A execução funcional com dados sintéticos **não é benchmark nem aceite integral do MVP**. Sob emulação `linux/amd64`, os segmentos TCP ficaram indisponíveis e os tempos absolutos não são de referência. Piloto, migração de política com operações em trânsito e rotação de chaves ficam para a Sprint 4; coleta e análise comparativas, para a Sprint 5.

O [plano de desenvolvimento](../../SPRINT-3.md) e a [revisão de partida e matriz C1–C6](../scope.md) preservam os critérios originais. A [baseline S2-15](../../sprint-2/evidence/s2-15.json) é evidência histórica apenas de C1.

## Revisão preparatória — referência de migração

A [ADR 0002](../../adr/0002-formatos-migracao.md) e os [contratos v2](../../../contracts/v2) estabelecem JWS General JSON e XML Signature em WS-Security como referências ao migrar participantes que já usam esses formatos. O [roteiro](../../../scripts/verify-migration/README.md) e o [corpus gerado em execução](../../../contracts/vectors/v2) registram como reproduzir o contraste de formatos e perfis sob X25519. Esse recorte preparatório não é evidência de aceite funcional da Sprint 3.

**Rodada da matriz:** `py -B scripts/verify-migration/verify.py --rfc9964 "$env:LOCALAPPDATA\Temp\opencode\cafi-rfc9964.txt" --report "$env:LOCALAPPDATA\Temp\opencode\cafi-migration-v2-final.json"`; `PASSED`, saída 0, zero skips. Revisão `531e61546da5b7b9e992c336b2a01a0fbc48a854`, árvore modificada, digest dos arquivos de entrada `74fcf014dadc524a2e0b6f34eea4730527f4dbeb205429affb784be11739c88a`; SHA-256 do relatório local não versionado: `2ab6520f445d1d0e9aa253ea0f2db54f382d55cd4fb8a5f7249e5a1fa565c8a4`. As quatro células chegaram a `SETTLED/MATCHED`, com a mesma boleta (SHA-256 `f6902e8f8529afe2fee1c01b6f2d489ef650dafd42f0d4b05ae6695666481644`) e TLS observado `TLSv1.3 / X25519 / TLS_AES_256_GCM_SHA384`.

| Célula | Plataforma REST pedido/resposta | Custodiante REST pedido/resposta | Administrador SOAP pedido/resposta |
|---|---:|---:|---:|
| v1 clássico (envelope próprio, ECDSA) | 1104 / 1285 | 1193 / 796 | 1961 / 2067 |
| v2 clássico (JWS ES256, WS-Security ECDSA) | 1456 / 1697 | 1574 / 1045 | 2701 / 2796 |
| v2 ML-DSA-65 REST; SOAP ECDSA | 5786 / 6027 | 5905 / 5375 | 2701 / 2796 |
| v2 DUAL REST (ES256 **e** ML-DSA-65); SOAP ECDSA | 6058 / 6288 | 6165 / 5657 | 2701 / 2796 |

Valores em **bytes de corpo HTTP**, não incluem cabeçalhos, tráfego TLS, tempo ou vazão. As duas primeiras linhas comparam formatos mantendo ECDSA e TLS; as três últimas comparam regimes REST mantendo JWS e TLS. O verificador validou OpenAPI v2 e carregou o WSDL v2 localmente; conferiu o vetor Compact da RFC 9964 com JWCrypto e CAFI EVP. JWCrypto 1.6.2 (com `cryptography` 50.0.2) cruzou os dois enlaces REST; SignXML 5.3.1 cruzou leitura SOAP e Fault assinado. O par independente usou `lxml` 6.1.3 e OpenSSL 4.0.3. Houve rejeições REST de assinatura/chave incorreta, duplicações, política incompatível e assinatura ausente em DUAL; SOAP rejeitou Body alterado/duplicado, referência externa, chave ou assinatura errada e DOCTYPE. São verificações do recorte do roteiro, **não** cobertura integral de T01–T14 nem benchmark.

SOAP PQ e duplo estão bloqueados; os casos REST PQ usam SOAP clássico, sem alegar proteção PQ em todo o fluxo. O bloqueio foi observado no par SignXML com a URI de `draft-eastlake-rfc9231bis-xmlsec-uris-11`, não deduzido da ausência de uma API de ML-DSA. Células com TLS híbrido, migração em trânsito, rotação, desempenho e T01–T14 integrais não pertencem a esta revisão.

**Regressão histórica:** `powershell -NoProfile -File scripts/verify-sprint1/verify.ps1` passou com saída 0, zero skips e todas as 12 etapas aprovadas; relatório local `.spikes/verify-sprint1/normal-1efc7fb56e87420cbea13b3a8ed667c1.json`, SHA-256 `cb94b4579b0319273ce4fcd766c0645ff0497642c3ad20ea1db4decfb1f586b7`. `powershell -NoProfile -File scripts/verify-c1/verify.ps1` passou nos 12 testes. A primeira tentativa de `py -B scripts/verify-sprint2/verify.py --report "$env:LOCALAPPDATA\Temp\opencode\cafi-migration-s2.json"` falhou por timeout (exit 124) em `administrator`; não foi contada como aprovada. Repetida isoladamente com `--report "$env:LOCALAPPDATA\Temp\opencode\cafi-migration-s2-final.json"`, a suíte **S2-14 passou**: `platform`, `settlement`, `custody`, `recovery`, `administrator`, `reconciliation` e `parser-and-identity` tiveram exit 0 e resultado `PASSED`, sem skips aceitos pelo verificador. Relatório local sanitizado não versionado, SHA-256 `1924ef84377704fb93af63d1c327296633b9c7e84d96f97262944ce3f6431e69`, sobre revisão `531e61546da5b7b9e992c336b2a01a0fbc48a854` com árvore modificada. Esses gates de regressão não equivalem ao aceite integral do MVP ou da Sprint 3.

## Tasks da Sprint 3

As verificações focadas de S3-05 a S3-07 foram feitas em árvore modificada, antes da rodada integrada em checkout limpo.

| Onde procurar por task | Estado / conteúdo esperado |
|---|---|
| S3-01 — [plano](../../SPRINT-3.md#s3-01--fixar-o-ponto-de-partida) e [matriz](../scope.md#matriz-de-aceite-operacional) | Revisão documental de referências, tarefas e testemunhos previstos; não é evidência funcional nem valida as células |
| S3-02 — políticas e credenciais | [Casos estáticos](s3-02.json): direções distintas, provisionamento externo, recusa de contexto/chave e regressão v1; sem alegar operação integrada v2 |
| S3-03 — envelopes e assinaturas | [Prova isolada](s3-03.json): bytes históricos e perfis v2 com chaves efêmeras, negativos por classe; não é aceite das células nos serviços |
| S3-04 — transporte | [POSTs sintéticos e negativos T08](s3-04.json): ambos os grupos observados em cliente e servidor nos três enlaces; sem afirmar processamento financeiro híbrido |
| S3-05 — integrações REST | [Matriz C1–C6](s3-05.json): dois enlaces v2 com política estática, pedidos/resultados/erros assinados, negativos DUAL e lançamentos; não demonstra SOAP nem MATCHED |
| S3-06 — integração SOAP | [C1/C4 WS-Security](s3-06.json): registro, consulta, Fault assinado, negativos T05/T07/T08 e limite de resposta; C2/C3/C5/C6 SOAP bloqueadas; não é repetição em commit limpo |
| S3-07 — instrumentação | [Dicionário](../medidas.md) e [amostra C6-REST/C4-SOAP](s3-07.json): segmentos por camada, bytes TLS pareados nas duas pontas, mecanismos e política por registro, sucesso e recusa por protocolo, discrepância induzida marcada inválida; segmentos TCP indisponíveis sob emulação amd64; sem benchmark |
| S3-08 — integração | [Matriz integrada, regressão S2-15 e contraprova](s3-08.json): casos por célula e enlace |
| S3-09 — encerramento | [Registro da mesma rodada, em checkout limpo](s3-09.json): hashes dos relatórios, equivalência de árvores, comandos e limites |

### Política estática S3-02

O provisionador offline `deploy.platform.identity.provision_link` admite `CAFI_REQUEST_PROFILE` e `CAFI_RESPONSE_PROFILE` (`legacy`, `jws-es256`, `jws-ml65`, `jws-dual`; no administrador, `legacy` ou `wsse-es256`). Se qualquer uma estiver definida, gera `public.json` com `integrationId`, `keys` públicos e duas entradas versionadas em `directions`, com emissor, destinatário, ambiente, ações, escopo e IDs de emissão/confiança. `CAFI_WIRE_PROFILE` continua o padrão da direção não especificada. Provisionar **volume novo antes de subir os pares**; não editar volume já usado nem publicar privadas. O emissor monta sua própria privada de mensagem, separada de TLS; o par usa o catálogo público. A configuração histórica ainda é legível. Não há ativação em trânsito ou grupo TLS híbrido nesta task.

### Transporte estático S3-04

`CAFI_TLS_GROUP=X25519MLKEM768` no provisionamento offline de **cada** enlace cria volumes novos para seus dois pares; omitir conserva X25519. Execute o provisionador dos três enlaces com o mesmo valor nas duas pontas de cada enlace (por exemplo, `docker compose run --rm -e CAFI_TLS_GROUP=X25519MLKEM768 identity` no projeto correspondente); a configuração fica no `public.json` montado, não no POST. Não editar volumes existentes nem configurar um grupo diferente por direção. A [prova isolada](s3-04.json) usou POST sintético sem handler financeiro; as células nos serviços são verificadas separadamente na [matriz integrada S3-08](s3-08.json).

Ao executar cada task, acrescentar aqui o link para a evidência sanitizada **depois de gerada**, indicando commit/estado da árvore, comando, ambiente, casos/células, resultado, exits, skips e limites. Para cada célula preservar a relação com os registros de pedido, resposta, erro, negativos e TLS nas duas pontas. Identificar falhas e bloqueios pelo mesmo ID de caso. Manter relatórios locais detalhados, credenciais e privadas fora do Git.

### Reprodução focada S3-06

Em checkout confiável, com Docker Engine Linux `amd64`, Compose, Git, Python ≥ 3.10 e a imagem `cafi-transport:s2-03` preparada conforme [S2-03](../../../spikes/s2-03/README.md), execute na raiz:

```powershell
py -B scripts/verify-sprint3-soap/verify.py --report "$env:LOCALAPPDATA\Temp\opencode\cafi-s3-06-soap.json"
```

O verificador cria projetos e volumes novos por célula, provisiona os três enlaces antes de iniciar os processos, executa C1/C4 SOAP, confere PostgreSQL e os mecanismos observados e classifica separadamente os bloqueios SOAP PQ. O relatório detalhado fica fora do checkout. Exigir saída 0, ambas as células e zero skips; a execução parcial (`C1` ou `C4`) serve apenas a diagnóstico. Não rode verificadores Compose simultaneamente: eles compartilham tags de imagens. As regressões S2 e REST estão identificadas na [evidência S3-06](s3-06.json); a matriz integrada e a reprodução em commit limpo pertencem a S3-08/09.

### Reprodução S3-08/S3-09

Em checkout limpo, com os pré-requisitos do [roteiro](../../../scripts/verify-sprint3/README.md) e o texto oficial da RFC 9964 fora do checkout:

```sh
python3 -B scripts/verify-sprint3/verify.py --rfc9964 "${TMPDIR:-/tmp}/rfc9964.txt" --report "${TMPDIR:-/tmp}/cafi-s3-08.json"
python3 -B scripts/verify-sprint3/verify.py --counterproof --report "${TMPDIR:-/tmp}/cafi-s3-08-counterproof.json"
```

Exigir saída 0 com zero skips na primeira e saída 1 na segunda. Para reproduzir a ordem da rodada registrada em S3-08/S3-09, use `--seed 412292884` no comando nominal. SHA-256 do relatório nominal: `4d9391cd1f069a029bff01883c437faa70d4d2080f7ceac00d97a225bcc23552`; da contraprova: `a43cc359f610c408ec152b5f70e5c55064f54ac88bc41bc558b0274d07f10188`.
