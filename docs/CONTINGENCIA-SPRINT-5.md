# Sprint 5 — contingência de entrega

**Entrega parcial: ensaio curto aceito, série oficial pendente.** A data de apresentação não autoriza mudar a ordem da [ADR 0004](adr/0004-recorte-coleta-final.md), diminuir amostras em silêncio ou anunciar o MVP completo. A prioridade é entregar uma demonstração verificável, com as lacunas explícitas. Use somente dados sintéticos.

## Ordem de trabalho

1. **Na janela da estação:** revisar a [correção de identificação do PostgreSQL](adr/0006-prontidao-postgresql-multiarch.md). Em checkout limpo da nova candidata, preparar novo rascunho e campanha. Revalidar a janela e o acesso privado. Executar `binding`, recuperar seu selo e encaminhar as trilhas ao revisor. Com o aceite explícito do mesmo selo e nova qualificação, executar `C1-v1-v2`, recuperar seu selo e submeter a análise. Não gastar a janela repetindo tentativa com o mesmo diagnóstico conhecido. Se a janela, a prontidão ou o parecer falharem, preservar a evidência e avançar a entrega documental.
2. **Fora da janela:** executar regressões offline, atualizar a matriz de evidência, preparar a apresentação e solicitar a leitura independente do pacote. Fazer uma busca focal pelos relatórios históricos; se os originais não aparecerem, manter as medições como indisponíveis. Não usar testes offline, artefatos de revisão antiga ou amostras de demonstração como substitutos das verificações atuais.
3. **Até duas horas antes da entrega:** congelar o pacote documental, não o protocolo experimental. Usar o melhor recorte válido e revisado. Sem selo aprovado, demonstrar apenas a proveniência histórica e explicar o bloqueio observado. Conferir links, hashes e acesso do revisor. Não remover a documentação-fonte antes de a substituição ser reproduzível.

## Situação e saída de cada tarefa

| ID | Na contingência | O que ainda exige aceite |
|---|---|---|
| S5-01 | Docker Desktop/WSL2 qualificado somente para o recorte de contingência, sujeito à abertura de cada tentativa. | Host Linux `amd64` nativo e janela efetiva para tempos; não prometer qualificação nativa. |
| S5-02 | **Ensaio curto encerrado e aceito.** Em `409d36f`, `binding` conciliou 13 de 13 ordens; C1 v1→v2 passou na mesma campanha. O revisor reproduziu a análise dos dois selos. | Calibrar taxa, prazos, aquecimento e fontes no host nativo; concluir S5-04, validar o encadeamento final e formalizar destino e acesso aos dados sanitizados. |
| S5-03 | Usar a [proveniência histórica verificada documentalmente][s4-t10]. A busca focal de 16/12 não encontrou `matrix.json` no destino privado local, no histórico Git ou nos diretórios `.spikes` consultados. | Conferir SHA-256 e origem se a equipe recuperar os relatórios; sem eles, não publicar convergência nem totais de atrito. |
| S5-04 | Mapear os [controles já demonstrados e as lacunas por ponta][s4-01]; conferir os testes focados disponíveis. | Testemunhos novos de A/U, reinícios em ambas as pontas por estado e reparo auditado onde faltam. |
| S5-05 | Relatar apenas evidência histórica e, se aprovado, o ensaio curto em seção separada. | Runner oficial e matriz de 45 execuções/585 ordens com reconciliação e revisão. |
| S5-06 | Comparação C1 v1→v2 disponível como ensaio, não como amostra oficial. | Série oficial de oito células elegíveis e quatro diagnósticos após o aceite da migração. |
| S5-07 | Entregar desenho de `BENCH_ECHO`, sem números de desempenho. | Execução nativa, fontes válidas e aceite da série anterior. |
| S5-08 | Entregar desenho de primitivas e handshakes, sem ranking ou IC inferido. | Execução nativa após `BENCH_ECHO`. |
| S5-09 | Usar a [matriz de cobertura](#matriz-de-cobertura-t01t14) e anexar saídas das regressões realmente executadas. | CI fixada e aceite integrado T01–T14 na candidata, não substituído pelo mapa ou pelo offline. |
| S5-10 | Responder primeiro sobre a viabilidade funcional no recorte histórico e distinguir compatibilidade de desempenho. | Análise oficial somente com os dados válidos e revisados; não calcular estatística da série a partir de um ensaio. |
| S5-11 | Usar o [guia operacional do ensaio](../bench/COLETA-FINAL.md), o [roteiro de demonstração](#roteiro-de-demonstração) e os [slides reproduzíveis de contingência](apresentacao/README.md#material-de-contingência). | Verificação da demonstração e revisão do PDF. |
| S5-12 | Revisor independente recuperou os selos e reproduziu a análise do ensaio byte a byte, sem modificar a campanha. | Reprodução integral da entrega, incluindo demonstração e recorte oficial, por pessoa/agente separado. |
| S5-13 | Registrar **entrega parcial** e distinguir revisão histórica, candidata e revisão do pacote. | Aceite do MVP e da campanha, decisões diferentes. Não marcar nenhum deles como concluído sem provas. |
| S5-14 | Índice de evidências públicas e privadas; manter fontes atuais e hashes. | Curadoria final só depois de reproduzir os comandos e validar acesso; nenhuma remoção automática. |
| S5-15 | Aprovada na base `11354fd`; preservar fixture, contratos e vetores. | Nenhuma nova ação de higiene necessária para o recorte. |

## Matriz de cobertura T01–T14

A tabela aponta fontes anteriores, **não resultados de reexecução na candidata**. Anexar, quando houver, comando, revisão, ambiente, código de saída e evidência do caso observado. Consulte também os [critérios de aceite](../README.md#critérios-de-aceite).

| ID | Fonte que orienta a verificação | Lacuna de aceite na candidata |
|---|---|---|
| T01 | [Fluxo C1][s2-registro] e [boleta](../tests/contracts/test_boleta.py). | Fluxo real e rejeição de valores inconsistentes. |
| T02 | [Idempotência C1][s2-registro]. | Criação simultânea e conflito com conteúdo alterado no ambiente integrado. |
| T03 | [Recuperação durante ativação][s4-07]. | Timeout após commit, reinício do worker e comparação dos lançamentos. |
| T04 | [Fluxo do administrador e conciliação][s2-registro]. | Indisponibilidade, preservação da liquidação e recuperação da atualização. |
| T05 | [Regressões de assinaturas](../tests/c1/test_standard_signatures.py) e [artefatos S3][s3-registro]. | Negativos em todos os perfis elegíveis. |
| T06 | [Testes DUAL](../tests/c1/test_dual_separability.py). | Prova integrada de recusa nos perfis DUAL elegíveis. |
| T07 | [Canonicalização JSON](../tests/contracts/test_canonical_json.py) e [XML](../tests/contracts/test_canonical_xml.py). | Rejeição pelo serviço antes de processar negócio. |
| T08 | [Grupos TLS](../tests/c1/test_tls_groups.py) e [sessões persistentes](../tests/c1/test_persistent_tls.py). | Identidade, certificados e grupos sem fallback observado. |
| T09 | [Evidências de reemissão][s4-01]. | Repetição e colisão de `messageId` verificadas junto com os efeitos. |
| T10 | [Matriz e oráculo históricos][s4-t10]. | Série atual, convergência e trilhas completas. |
| T11 | [Controles e lacunas de ativação][s4-01]. | Negativos A/U, revogação e reconstrução da política por ponta. |
| T12 | [Eventos](../tests/contracts/test_events.py) e [relatos da Sprint 2][s2-registro]. | Lacuna, sequência e divergência financeira por campo no fluxo real. |
| T13 | [Testemunhos de reinício e recuperação][s4-07]. | Reinícios nos pontos de commit exigidos e efeito único. |
| T14 | [Vetores assinados](../tests/contracts/test_signed_vectors.py) e [interoperabilidade da Sprint 3][s3-registro]. | Cruzar vetores, mecanismos e provas independentes em todas as células elegíveis. |

## Roteiro de demonstração

1. Mostre a boleta sintética até `SETTLED` e `MATCHED`. Na ausência de ensaio novo validado, use a [trilha histórica descrita na S4-07][s4-07] como evidência anterior, não como demonstração ao vivo.
2. Mostre a troca com operação em trânsito, o testemunho bilateral de política/TLS, a recuperação por consulta e a recusa sem fallback. Explique por que conclusão da operação e convergência dos enlaces são medidas distintas.
3. Separe custo de contrato, interoperabilidade, bloqueios e atrito. A stack histórica restringe SOAP a C1/C4; assinatura SOAP clássica e troca de chaves TLS híbrida não significam autenticação TLS pós-quântica.
4. Encerre com o estado real: o que foi histórico, o que foi reproduzido agora e o que não pôde ser medido. Não use tempos WSL2 como resultados nativos nem apresente a tentativa inválida como amostra.

## Resposta parcial e limites

Os registros da Sprint 4 sustentam a viabilidade da migração no recorte de laboratório, mas não recuperam a convergência ou o total de atrito. O `binding` aceito em WSL2 reforça essa conclusão para 13 ordens sintéticas, com duas operações financeiras em trânsito na ativação. Esse resultado não substitui a matriz de 45 execuções.

O [controle preparatório da Sprint 3][s3-referencia] comparou a mesma boleta, ECDSA e X25519. A tabela é **histórica**: diferenças v2 − v1 em bytes de corpo HTTP, não cabeçalhos, TLS ou tempos.

| Enlace | Pedido | Resposta |
|---|---:|---:|
| Plataforma REST | +352 B | +412 B |
| Custodiante REST | +381 B | +249 B |
| Administrador SOAP | +740 B | +729 B |

JWCrypto e SignXML ofereceram provas independentes no recorte histórico; a stack bloqueou SOAP PQ. Não extrapolar esses resultados para TLS híbrido, latência, vazão ou produção. Sem a campanha nativa não há ranking de desempenho nem intervalo de confiança oficial.

### Ensaio curto atual: C1 v1→v2

Em `409d36f`, o revisor reproduziu a comparação com a mesma boleta, ECDSA e X25519. Os valores abaixo são **v2 − v1**, em bytes, uma comparação por enlace. O intervalo TLS é reportado do ponto de vista do cliente e não inclui o handshake; os contadores TCP do kernel são uma fonte separada.

| Enlace | Corpo HTTP pedido / resposta | TLS escrito / lido |
|---|---:|---:|
| Plataforma REST | +352 / +412 | +357 / +417 |
| Custodiante REST | +381 / +249 | +386 / +255 |
| Administrador SOAP | +740 / +729 | +743 / +729 |

O recorte v2 confirmou JWCrypto nos dois enlaces REST e SignXML em SOAP clássico, incluindo resposta e Fault assinados. O diagnóstico SOAP PQ verificou a primitiva ML-DSA-65, mas o SignXML não reconheceu a URI e o conector permaneceu sem suporte.

`shortComplete: true` indica que o runner completou o ensaio; `officialCellsCompleted: 0`. Os selos, qualificações e trilhas para o revisor ficam no pacote privado e não são publicados com o código.

[s2-registro]: https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/docs/sprint-2/evidence/registro.md
[s3-registro]: https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/docs/sprint-3/evidence/registro.md
[s3-referencia]: https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/docs/sprint-3/evidence/registro.md#revisão-preparatória--referência-de-migração
[s4-01]: https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/docs/sprint-4/evidence/encerramento.md#s4-01--definição-e-cobertura-funcional
[s4-07]: https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/docs/sprint-4/evidence/s4-07-local.md
[s4-t10]: https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/docs/sprint-4/evidence/encerramento.md#t10--convergência
