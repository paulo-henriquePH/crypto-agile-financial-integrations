# Plano da Sprint 5 — coleta final e encerramento

**Estado: planejada.** Este plano não registra resultados, testes aprovados nem disponibilidade confirmada do host.

## Objetivo e ponto de partida

Responder à pergunta de pesquisa: qual é o custo operacional e de compatibilidade de migrar gradualmente integrações REST/JSON e SOAP/XML para criptografia pós-quântica sem interromper o processamento? A entrega deve permitir que outra pessoa instale e verifique o MVP, reproduza a coleta e regenere as tabelas a partir do conjunto de dados entregue.

- A [Sprint 4](sprint-4/README.md) demonstrou nove transições com operações em trânsito, sem perda ou duplicidade nas rodadas aprovadas. Tempos de convergência e totais de atrito dessas rodadas não estão disponíveis: os relatórios originais não foram localizados. A [nota de encerramento](sprint-4/evidence/encerramento.md) também registra cobertura parcial da S4-01. Não usar o piloto emulado nem as rodadas históricas como repetições da série final.
- A [ADR 0004](adr/0004-recorte-coleta-final.md) fixa a ordem da coleta: **migração → bytes e compatibilidade → tempos de `BENCH_ECHO` → primitivas e handshake**. A série seguinte começa somente depois do aceite da anterior. O [runner do piloto](../bench/PILOTO.md) ainda descreve outro recorte e não é o protocolo final.
- A [SPEC](../SPEC.md#8-verificação-e-critérios-de-entrega) define o aceite do MVP. Preservar contratos e vetores v1/v2, os invariantes financeiros e a regra de não reduzir a proteção automaticamente. A [ADR 0005](adr/0005-separabilidade-perfil-duplo.md) delimita o DUAL; não adotar assinatura composta nem alterar o binding nesta sprint.

## Coordenação dos agentes

O **agente coordenador** é um papel transversal, não uma tarefa adicional. Mantém um registro curto por tarefa (ID, estado, executor, revisor, dependência ou bloqueio e referência à evidência). Encaminha o trabalho, mas não executa nem aprova as entregas. Libera tarefas dependentes só após aprovação do revisor. Pode encaminhar tarefas independentes em paralelo, sem disputar o host de medição nem alterar a ordem da ADR 0004. Falta de acesso, evidência ou decisão de escopo vira bloqueio explícito, não suposição nem autorização implícita.

- **Para o executor:** enviar apenas ID, objetivo, escopo e limites, arquivos ou seções relevantes, critérios de aceite e formato de retorno. Referenciar diffs, logs e evidências por caminho, revisão ou `runId`; não repassar o plano inteiro nem copiar o histórico. Incluir as restrições que afetam a tarefa e ampliar o contexto só se faltar algo para executá-la com segurança.
- **Para o revisor:** enviar os critérios originais, a revisão ou o diff e as evidências verificáveis, não apenas o resumo do executor. O agente revisor decide em sessão separada.
- **Para o retorno:** o executor informa o que mudou, as verificações feitas, as evidências e os bloqueios. O revisor devolve **aprovado**, **ajustes necessários** ou **bloqueado**, com justificativa verificável. Em nova rodada, o coordenador repassa só os ajustes pendentes e as referências que mudaram.

**Exemplo de instrução — recorte da S5-15:** “Mova `docs/sprint-3/evidence/s3-07.json` para `fixtures/` e ajuste a referência em `bench/test_preparation.py`. Preserve os bytes e o SHA-256. Não remova a documentação das sprints nesta etapa. Retorne os caminhos alterados, o SHA-256 e o resultado do teste afetado. A revisão deve ocorrer antes do congelamento da coleta.”

## Backlog e agentes

As colunas identificam **papéis de agentes**, não membros da equipe nem perfis já configurados. O agente executor produz a entrega e registra revisão, comandos e evidências. O agente revisor trabalha em sessão separada, confere a entrega contra os critérios de aceite e registra aprovação ou bloqueio com justificativa, sem editar o trabalho que está revisando. Se houver ajustes, o executor corrige e encaminha para nova revisão. A aprovação de um agente não substitui autorizações humanas para acesso ao host, publicação ou integração de branches.

Dependência significa entrega revisada. Preparação, documentação e verificações funcionais podem avançar em paralelo, mas não podem disputar recursos com o host durante uma coleta. As tarefas de curadoria e higiene usam os IDs S5-14 e S5-15 sem renumerar o backlog: a ordem de execução é a das dependências, não a dos IDs.

| Tarefa | Depende de | Agente executor | Agente revisor |
|---|---|---|---|
| S5-01 — Reservar e qualificar o host nativo | — | Infraestrutura | Metodologia experimental |
| S5-02 — Preparar o runner e congelar o protocolo final | S5-01 para o ensaio no host; ajustes da S5-15 que afetam a execução ou os hashes de entrada, antes do congelamento | Ferramentas de coleta | Metodologia experimental |
| S5-03 — Resolver a proveniência histórica da Sprint 4 | — | Evidências históricas | Rastreabilidade |
| S5-04 — Completar os controles de ativação | — | Integração | Segurança |
| S5-05 — Coletar a matriz de migração | S5-01, S5-02 e controles S5-04 | Experimentos | Continuidade financeira |
| S5-06 — Medir bytes e custo de compatibilidade | S5-05 | Compatibilidade REST/SOAP | Segurança |
| S5-07 — Medir a operação equivalente | S5-06 | Experimentos | Metodologia experimental |
| S5-08 — Medir primitivas e handshakes | S5-07 | Experimentos | Criptografia e TLS |
| S5-09 — Verificar T01–T14 e a CI do MVP | S5-04, S5-05 e S5-06 para o aceite final | Verificação | Aceite técnico |
| S5-10 — Analisar e responder à pergunta de pesquisa | S5-05 a S5-08 para a versão final | Análise de dados | Revisão estatística |
| S5-11 — Entregar guia operacional e roteiro de demonstração | S5-02 para os comandos; S5-09 e S5-10 para a versão final | Documentação | Reprodutibilidade |
| S5-12 — Reproduzir a entrega de forma independente | S5-09 a S5-11, S5-14 e S5-15 | Reprodução independente | Rastreabilidade |
| S5-13 — Fechar a entrega e o status do MVP | S5-03 e revisão da S5-12 | Encerramento | Aceite técnico |
| S5-14 — Arquivar as sprints e consolidar a documentação final | S5-03, S5-09 a S5-11 e S5-15 | Curadoria documental | Rastreabilidade |
| S5-15 — Fazer a higiene do repositório | — | Manutenção do repositório | Verificação |

### S5-01 — Reservar e qualificar o host nativo

- **Entrega:** reserva de Linux `amd64` nativo e janela exclusiva; manifesto com hardware, SO/kernel, Docker/Compose, revisão, digests das imagens, versões fixadas, afinidade, memória, governador e política de frequência. Confirmar arquitetura do host e do daemon, não apenas a da imagem. Usar a stack da [ADR 0001](adr/0001-stack.md) e dados sintéticos.
- **Aceite:** evidência de CPUs reservadas, ausência de carga concorrente, loopback funcional, relógios, espaço e destino privado para os artefatos. Confirmar também uma janela de reprodução independente. Se não houver host, registrar o bloqueio e aplicar a contingência abaixo.

### S5-02 — Preparar o runner e congelar o protocolo final

- **Entrega:** comandos documentados de preparação, coleta e análise em `bench/`. Reaproveitar `bench.pilot`, `scripts/verify-sprint4/matrix.py` e os verificadores de fontes. O modo final valida ordem, células, volumes, sementes, taxa de chegada fixa, timeouts, aquecimento, drenagem e reinício entre execuções; não inclui a grade exploratória. Definir taxa e prazos no ensaio curto antes de congelar, sem usar o ensaio na série.
- **Aceite:** ensaio confirma revisão/imagens, prontidão do ambiente, mecanismo observado nas duas pontas, contadores TLS/TCP, bytes por intervalo em conexão persistente, CPU/memória e trilhas financeiras. Testar entradas inválidas e checkpoints: retomada não sobrescreve tentativas, não aceita repetição duplicada nem perde falhas. Manifestos e trilhas são gravados e recuperados pelo `runId` com conferência de SHA-256. Fixar onde os dados sanitizados serão entregues e quem terá acesso antes da coleta.

### S5-03 — Resolver a proveniência histórica da Sprint 4

- **Entrega:** busca com prazo até o fim do primeiro dia pelos `matrix.json` aprovados ou trilhas originais verificáveis. Se localizados, conferir hashes, revisão, ambiente, semente, vínculos entre trilhas e relatórios e zero skips; extrair resumo sanitizado de convergência e atrito.
- **Aceite:** publicar os valores com proveniência verificável ou encerrar a busca com registro explícito de indisponibilidade. Uma nova rodada pode comprovar T10 na Sprint 5, mas não preenche a medição histórica.

### S5-04 — Completar os controles de ativação

- **Entrega:** recuperar evidência válida ou executar verificações focadas de `A+ε` e `U+ε` com relógio de segurança controlado (em `U+ε`, o envelope antigo ainda deve estar válido para isolar a janela); reinício em ambas as pontas de cada enlace nos estados `PREPARED`, `SCHEDULED` e `ACTIVE`, com política reconstruída antes da primeira admissão ou emissão; reparo administrativo auditado em nova versão, sem reescrever a agenda anterior.
- **Aceite:** os testemunhos identificam política, relógio, enlace, ponta e resultado. Confirmar recusa de nova requisição na conexão antiga após A, revogação durante a janela e recusa sem fallback ou efeito financeiro. Não repetir toda a matriz nominal para suprir um teste focal ausente.

### S5-05 — Coletar a matriz de migração

- **Entrega:** cinco repetições das nove transições: binding v1→v2, C1→C2/C3/C4/C5/C6 e rotações C1/C2/C3. Cada célula usa ambiente isolado, 13 ordens ofertadas a cada 5 s e ativação com operação em trânsito: **45 execuções de célula, 585 ordens previstas**. Guardar matriz, trilha por célula, negativos e manifesto.
- **Aceite:** conferir cada ID nas três bases: admissão, um débito e um crédito, liquidação, registro no administrador e conciliação `MATCHED`. Exigir tráfego antes/depois de A, política e grupo TLS observados bilateralmente, sem perda, duplicidade, pendência ou skip na série nominal. Medir convergência pelo oráculo por enlace, não pelo primeiro sucesso nem pelo fim da última ordem. Classificar recusas, interrupções, consultas de recuperação e reenvios autorizados por identidade e desfecho, sem somar categorias sobrepostas. A contraprova sem testemunho TLS deve falhar pelo motivo esperado; controles negativos intencionais ficam separados da série nominal.

### S5-06 — Medir bytes e custo de compatibilidade

- **Entrega:** uma medição de bytes por célula elegível, identificando pedido/resposta e corpo HTTP separadamente de TLS. Comparar C1 v1 com C1 v2 no mesmo enlace, boleta, ação, ECDSA e X25519; usar C1 v2 como referência de cada série de perfis sob condições equivalentes. Para o custo de compatibilidade registrar: **mudança de contrato** (rotas, mídia, ação SOAP, envelopes, chaves e quebra para par não migrado); **interoperabilidade** (produção e verificação nas duas direções com JWCrypto/SignXML, versões e recorte); **bloqueios** (célula e causa); **atrito** (contagens e convergência da S5-05, com controles de par sem capacidade, DUAL incompleto e grupos TLS disjuntos).
- **Aceite:** classificar as 12 células: REST C1–C6 e SOAP C1/C4 elegíveis, SOAP C2/C3/C5/C6 bloqueadas com diagnóstico na stack fixada. Bloqueio não é skip, zero, amostra descartada nem autorização para voltar a v1. Distinguir assinatura verificada por biblioteca genérica de perfil DUAL validado pela política do projeto. Descrever fluxos mistos por enlace: SOAP continua com assinatura clássica, e a autenticação do TLS permanece tradicional mesmo com grupo híbrido.

### S5-07 — Medir a operação equivalente

- **Entrega:** `BENCH_ECHO` em REST C1–C6 e SOAP C1/C4, com conexões novas e persistentes: **16 cenários × 10 execuções independentes**. Por execução, 100 ciclos de aquecimento e 1.000 medidos, em loopback com um cliente e carga de chegada fixa. Reiniciar pares e gerador, aplicar ordem aleatória com semente e observar fila, atrasos e slots não atendidos.
- **Aceite:** mesma semântica, payload e resposta verificada em ambos os bindings. Registrar latência, tempos por camada, vazão, CPU e memória por processo com fontes válidas. Separar regimes de conexão e conferir que o handshake ocorre uma vez por sessão persistente, sem tomar contadores cumulativos por troca. Não usar o tempo da liquidação simulada como latência de aceitação nem comparar a função do custodiante com a do administrador como se fosse a mesma operação.

### S5-08 — Medir primitivas e handshakes

- **Entrega:** 10 execuções independentes por cenário de primitivas e de handshake C1/C4. Por execução, 1.000 amostras na série de primitivas (geração de chaves, assinatura e verificação ECDSA/ML-DSA sem serialização) e 200 handshakes na série TLS (X25519 e X25519MLKEM768, conexões novas e sem retomada).
- **Aceite:** publicar tempo e tamanhos das primitivas e tempo, bytes TLS e segmentos TCP do handshake, com fontes e unidades identificadas e observações pareadas nas duas pontas. Manter amostras de aquecimento fora da análise. Não inferir custo do perfil inteiro a partir da primitiva isolada.

### S5-09 — Verificar T01–T14 e a CI do MVP

- **Entrega:** matriz de aceite com uma linha por ID e, quando aplicável, configuração, protocolo e enlace; indicar revisão, comando, ambiente, resultado, código de saída e evidência. Reaproveitar verificadores existentes, executar regressões históricas e casos elegíveis na revisão candidata, completar lacunas e executar a CI especificada para C1 e verificações criptográficas em runner fixado. A coleta completa fica fora da CI.
- **Aceite:** T01–T04/T09/T12/T13 cobrem fluxo, idempotência, falhas, recuperação e conciliação; T05–T08 cobrem mensagens e transporte no escopo elegível; T10/T11 usam a matriz e os controles de ativação; T14 cruza vetores v1/v2, provas independentes e mecanismos observados nas células elegíveis. Revisão antiga, execução com mocks ou teste pulado não conta como aceite da candidata. Cada falha ou ausência de evidência obrigatória fica explícita.

### S5-10 — Analisar e responder à pergunta de pesquisa

- **Entrega:** script de análise e relatório que começa por continuidade e atrito, passa por compatibilidade e só então compara custos operacionais. Apresentar mediana, intervalo interquartil e p95 de latência; média e desvio-padrão de vazão e recursos entre execuções; diferenças de tempo e bytes contra C1 sob condições equivalentes. Calcular IC95% com 10.000 reamostragens bootstrap **entre execuções**, inclusive para razões em relação à referência.
- **Aceite:** tabelas e gráficos remontam aos manifestos e registros brutos. Manter valores atípicos válidos e discutir sua influência. Documentar amostra pequena, carga sintética, loopback, ausência de HSM, diferenças entre bibliotecas e não equivalência dos níveis de segurança de ES256 e ML-DSA-65. Não publicar p99 nem inferir desempenho em produção, vazão máxima ou efeito de RTT real. Resultado inconclusivo não vira ranking; sem limiar absoluto de desempenho.

### S5-11 — Entregar guia operacional e roteiro de demonstração

- **Entrega:** instruções a partir de checkout limpo para preparar chaves/certificados e cadastros sintéticos, subir o ambiente, verificar prontidão, executar testes e demonstração, ativar política, coletar, analisar e limpar o ambiente sem edição manual de banco. Roteiro: boleta até `SETTLED`/`MATCHED`, troca com ordem em trânsito, evidência da política e do TLS por enlace, recuperação por consulta e recusa sem fallback. Encerrar com compatibilidade, resultados e limites; preparar capturas sanitizadas como alternativa à demo ao vivo, identificadas como execução anterior. Entregar a apresentação final em PDF com os fontes necessários para reproduzi-la.
- **Aceite:** cada comando existe na revisão entregue e informa saída esperada e diagnóstico básico. Demonstrar a diferença entre um fluxo misto funcional e proteção pós-quântica em todos os enlaces. A demonstração não substitui o aceite técnico.

### S5-12 — Reproduzir a entrega de forma independente

- **Entrega:** o agente de Reprodução independente, que não implementou o runner ou a análise, não escreveu o guia nem executou a matriz oficial, parte apenas do README em um checkout limpo da candidata após a curadoria e a higiene. Sem ajuda dos agentes autores, executa os testes afetados pela limpeza e a demo, roda um recorte declarado da coleta no host qualificado — incluindo uma transição e sua contraprova — e regenera as tabelas oficiais a partir dos dados arquivados, sem repetir a campanha inteira.
- **Aceite:** registrar revisão antes/depois, comandos, ambiente, códigos de saída, `runId`, hashes e diferenças. Distinguir a revisão medida da revisão de entrega; usar a revisão congelada quando a reprodução de um manifesto oficial exigir as entradas originais. Conferir links, acesso ao pacote de evidências, ausência de artefatos locais ou segredos versionados e a regeneração dos mesmos valores com as entradas e sementes entregues. Se houver correção, repetir a parte afetada antes de aprovar.

### S5-13 — Fechar a entrega e o status do MVP

- **Entrega:** registrar no README o resultado do aceite, os limites e as revisões medida e entregue. Consolidar a proveniência no pacote de evidências, não em um novo diretório de sprint na árvore final. Identificar protocolo, manifestos, dados brutos sanitizados, matriz T01–T14, tabelas, gráficos, relatório e roteiro com localização e hashes. Material local não sanitizado e segredos permanecem fora do Git.
- **Aceite:** T01–T14 aprovados no escopo elegível, migração conforme os invariantes, resultados reproduzíveis e cada item com evidência ou impedimento explícito. A revisão final distingue **MVP aceito** de **campanha completa**. Se faltar requisito obrigatório, entregar como parcial e nomear o requisito, o responsável e o impacto. Não publicar nem integrar branches sem autorização.

### S5-14 — Arquivar as sprints e consolidar a documentação final

- **Entrega:** manter como documentação da entrega apenas o [README](../README.md), o [modelo de ameaças](security/threat-model.md), as [ADRs](adr/) e a apresentação final em `docs/apresentacao/`. Consolidar no README os comandos indispensáveis hoje dispersos, os invariantes e critérios de aceite da SPEC, os resultados e limites e o acesso ao pacote de evidências. Preservar código, contratos, vetores, fixtures, scripts e configurações.
- **Arquivamento:** antes de retirar `docs/SPRINT-*.md` (incluindo este plano), `docs/sprint-*/`, as apresentações intermediárias, `SPEC.md`, `AGENTS.md`, `.context/` e os guias avulsos substituídos, registrar o commit que os preserva e conferir que o revisor consegue acessar o pacote com relatório, matriz T01–T14, manifestos e dados sanitizados. Preservar o histórico Git. Redirecionar links das ADRs, do modelo de ameaças e do README para os novos destinos ou para referências fixadas ao commit histórico.
- **Aceite:** somente as quatro peças de documentação permanecem na árvore final; os comandos necessários foram preservados e os links e âncoras foram conferidos. Não excluir a documentação se a revisão de arquivo ou o pacote necessário à reprodução estiver inacessível.

### S5-15 — Fazer a higiene do repositório

- **Entrega:** inventariar arquivos versionados e locais, distinguir artefatos gerados de insumos de testes e evidências, e remover da árvore só o que for comprovadamente descartável. Ajustar `.gitignore` e `.dockerignore` com caminhos específicos para caches, relatórios locais e saídas geradas, sem mascarar vetores ou outros insumos. Antes do congelamento, mover a amostra `docs/sprint-3/evidence/s3-07.json` usada por [`bench/test_preparation.py`](../bench/test_preparation.py) para `fixtures/`, atualizar o teste e manter os mesmos bytes e SHA-256.
- **Aceite:** o inventário justifica o que saiu e o que foi preservado; os testes afetados passam e nenhum contrato, vetor ou evidência necessária à reprodução é perdido. Não usar a higiene para refatorar serviços ou reorganizar o caminho medido. Se um ajuste posterior alterar entradas da coleta, tratar a revisão e a repetição afetada conforme a regra de rodada inválida, sem misturar revisões.

## Calendário e decisões de contingência

Para entrega sob prazo com dependências não liberadas, use o [roteiro de contingência e a matriz de cobertura](CONTINGENCIA-SPRINT-5.md). Esse roteiro não aprova uma etapa nem substitui os critérios acima.

| Janela | Prioridade |
|---|---|
| Dia 1 | O coordenador abre o registro de tarefas, define as sessões dos agentes e confirma o acesso ao host. Inventariar arquivos e mover a fixture antes de congelar as entradas; ensaiar o modo final; buscar evidência histórica; iniciar verificações focadas, regressões e guias. |
| Dia 2 | Concluir os controles focados e rodar/revisar a matriz de migração. Não liberar bytes/compatibilidade antes da aprovação. |
| Dia 3 | Fechar bytes/compatibilidade e iniciar `BENCH_ECHO`; reservar janela contínua sem tarefas concorrentes no host. |
| Dia 4 | Concluir os tempos e analisar; fechar o mapa T01–T14, preparar a apresentação final e consolidar o pacote de evidências. |
| Dia 5 | Conferir o arquivo histórico e concluir a curadoria; reproduzir a árvore final em checkout limpo; corrigir e repetir as verificações afetadas, ensaiar a apresentação e registrar o aceite. |

- **Host nativo indisponível:** aplicar a ADR 0004. Qualificar e documentar o ambiente disponível para continuidade, bytes e compatibilidade, sem aprová-lo para a série de tempos nativa. Sustentar conclusões nesses dados quando válidos; tempos em emulação descrevem apenas aquele ambiente, sem comparação inferencial ECDSA × ML-DSA. Marcar a campanha de tempos nativa como incompleta.
- **Rodada inválida:** preservar dados e diagnóstico; não contar como repetição válida falha de fonte, mecanismo divergente, timeout, drop, pendência ou skip obrigatório. Identificar causa e reexecutar conforme a regra congelada; se a revisão ou protocolo mudar, explicitar a fronteira e repetir a série afetada, sem misturar condições incompatíveis. Atípico válido não é motivo para repetir.
- **Prazo insuficiente:** manter a ordem da ADR e encerrar na última série completa. Relatar exatamente quais execuções ou testemunhos faltam; não reduzir a amostra em silêncio. RTT de 20/80 ms, concorrência 8/32, vazão máxima, COSE, SOAP PQ e autenticação PQ do TLS não fazem parte da entrega. Mudança em contrato, segurança ou metodologia experimental exige decisão explícita e atualização da SPEC/ADR pertinente.

Um bloqueio revisado não libera a próxima série de coleta. Ainda assim, na data de entrega, analisar e reproduzir o que estiver disponível e fechar o relatório com os critérios não atendidos, sem marcar o pacote completo por conveniência.
