# ADR 0003 — Preparação da agenda e dos testemunhos do piloto

**Status:** decisão de método preparatória, sem coleta validada. **Data:** 2026-12-07.

## Contexto e alternativas

A [SPEC §7](../../SPEC.md#7-observabilidade-e-avaliação), o [escopo S4-06](../sprint-4/scope.md#piloto-e-congelamento-da-coleta) e a [S3-07](../sprint-3/medidas.md) exigem comparar taxa ofertada à atendida sem omissão coordenada. Um gerador *closed-loop* acoplaria o próximo envio ao tempo de resposta, ocultando saturação; deslocar slots atrasados teria o mesmo efeito. Comparar diretamente custodiante REST e administrador SOAP confundiria transporte e função financeira. A instrumentação S3-07 só testemunha conexões novas por troca.

## Decisão

Usar agenda *open-loop* monotônica com slots absolutos, fila limitada e rastreio por ID sintético de oferta, atraso, envio, resultado e perdas do gerador; nunca baixar a taxa silenciosamente. Manifesto JSON Schema 2020-12 por execução inclui revisão, ambiente, bibliotecas, sementes de cenário/intercalação, configuração, amostragem e aquecimento, rede, política, relógio financeiro e procedimento de reinício. Intercalar configurações por semente e reiniciar processos entre execuções independentes. As 30 execuções, 10.000 primitivas, 1.000 handshakes, 5.000 ciclos e aquecimentos do README são **ponto de partida**, não parâmetros confirmados; S4-09 somente após S4-08 decide estabilidade, taxas, rampas e duração por observação do piloto.

Usar adapters de operação sintética `BENCH_ECHO`: mesmo ID e string de dados, resposta com ID e SHA-256 dos mesmos bytes UTF-8 nos dois protocolos. São codecs lógicos de preparação em `bench/`, sem rotas financeiras, sem afirmar proteção JWS/WS-Security ou TLS: integração posterior deve envolver ambos na política e nos mecanismos reais e comprovar equivalência das respostas. O ciclo financeiro, aceitação, consulta, publicação e conclusão são séries distintas. A recusa por mecanismo, assinatura, política ou TLS divergente invalida a série e conserva a falha. TCP_INFO indisponível é `null`, nunca zero; a política de obrigatoriedade da fonte deve ser resolvida no piloto. Para conexão persistente, exigir contador e ID da sessão por intervalo de troca e handshake uma vez por sessão antes de validar; o registro S3-07 de conexão nova não pode ser reciclado.

## Consequências e limites

Não altera contratos/vetores v1/v2, política operacional, serviços ou resultados históricos. A preparação testa contabilidade local e schema, **não** capacidade de carga, autenticação, fontes reais, migração T10/T11 ou estatística comparativa. O gate S4-09 depende de S4-08. Executar piloto somente em host dedicado, com protocolo e parâmetros versionados, logs sanitizados, hashes e validação de ambas as pontas; reconciliar IDs com persistência e efeitos, inclusive pendências bloqueadas, antes de alegar zero perdas. [README de bench](../../bench/README.md) indica comandos focados e pendências.
