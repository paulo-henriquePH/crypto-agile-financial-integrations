# Plano de desenvolvimento da Sprint 3 — formatos e perfis nos serviços

**Plano histórico, não registro de implementação.** A [revisão pré-Sprint 3](adr/0002-formatos-migracao.md) altera o objeto da comparação. O [escopo](sprint-3/scope.md) separa células elegíveis de bloqueios. A base normativa é a [SPEC](../SPEC.md) e a metodologia é a do [README](../README.md#metodologia-de-avaliação).

## Objetivo, escopo e invariantes

Executar C1–C6 em JWS com políticas fixas por integração; em WS-Security, executar as células clássicas C1/C4 e documentar a lacuna PQ (C2/C3/C5/C6). Observar mecanismos, tempos, tamanhos e recursos. Verificar mensagens válidas **e rejeitar as inválidas nos serviços**, inclusive quando restar apenas uma assinatura válida no perfil duplo. C1 v1 da S2-15 é referência histórica; C1 nos bindings v2 é a referência clássica das séries de migração.

- Preservar boleta imutável, decimais exatos e histórico ordenado. `202 RECEIVED` não é aceite nem liquidação. Falha técnica não rejeita a boleta. Preservar inbox/outbox, autenticação antes de replay, identidade lógica independente da assinatura, efeito e deduplicação atômicos; consultar antes de reenviar. Conciliação compara três fontes sem alterar o financeiro.
- Conservar escopo de carteira/ação, correlação da tentativa, validade UTC e relógio financeiro separado, limite de 256 KiB e profundidade 32. Sem negociação para perfil inferior. Usar somente dados sintéticos e credenciais privadas externas.
- Adiar ativação em trânsito, rotação, migração sob carga, piloto e benchmark definitivo para as Sprints 4/5. Não mudar campos, bytes canônicos, semântica, segurança ou método para fazer um teste passar. Quebra exige decisão, versão e migração explícitas, SPEC/ADR, vetores atualizados e repetição dos testes afetados e integrados; preservar a referência histórica.

## Backlog de commits

Ordem estrita: cada task depende do commit aprovado da anterior. Resultados e commits abaixo são **planejados**.

| Task | Resultado | Papel executor | Conventional Commit planejado |
|---|---|---|---|
| S3-01 | Revisão de partida e critérios | Documentação | `docs(sprint3): registrar plano e matriz de aceite` |
| S3-02 | Políticas estáticas e credenciais isoladas | Identidade | `feat(policy): resolver perfis e chaves por integração` |
| S3-03 | Três perfis JWS e referência clássica WS-Security | Criptografia | `feat(crypto): integrar assinatura ML-DSA e dupla` |
| S3-04 | Grupos exigidos nos canais | Transporte | `feat(tls): selecionar e observar grupo por enlace` |
| S3-05 | Dois enlaces REST protegidos | Integração REST | `feat(rest): executar contratos nos seis perfis de configuração` |
| S3-06 | Registro e consulta SOAP clássicos; lacuna PQ | Integração SOAP | `test(soap): verificar referencia WS-Security e limites PQ` |
| S3-07 | Medidas por camada | Observabilidade | `feat(metrics): instrumentar mecanismos e custos por camada` |
| S3-08 | Verificação integrada reproduzível | Integração e testes | `test(sprint3): verificar matriz e regressão financeira` |
| S3-09 | Repetição independente e índice | Documentação | `docs(sprint3): consolidar evidências da revisão verificada` |

### S3-01 — Fixar o ponto de partida

- **Entrada:** planos, índices e evidências das Sprints 1/2, contratos v1/v2, ADRs e serviços atuais.
- **Entrega:** este plano, [escopo e matriz](sprint-3/scope.md) e [índice](sprint-3/README.md). **Aceite:** referências identificam exatamente o que foi demonstrado; cada célula tem tasks e testemunhos previstos, sem confundir a revisão preparatória v2 com o aceite da sprint.
- **Verificação/evidência:** conferir links, IDs, revisões e diff contra SPEC/README; o artefato é a matriz documental, sem resultado de teste funcional.

### S3-02 — Resolver política, identidade e chaves

- **Entrada:** [política C1](../c1/policy.py), provisionamento e catálogo local, SPEC §5. **Entrega:** configuração imutável por integração, direção e versão, provisionada antes de iniciar os processos; separar chaves de mensagem por participante/algoritmo das credenciais TLS.
- **Aceite:** par autenticado seleciona a política; `policyVersion` apenas referencia versão permitida. Validar SAN, `senderId`, destinatário, ambiente, ação e carteira antes de replay. Emissão exige `ACTIVE`; verificação exige chave confiável válida, de uso correto, não revogada. Sem confiança importada do envelope.
- **Verificação/evidência:** configurar simultaneamente direções com requisitos diferentes; emitir/verificar com chaves autorizadas e recusar versão, chave de outro enlace, uso, estado ou escopo incorretos. Registrar decisão, direção e IDs públicos por caso, sem material privado.

### S3-03 — Aplicar perfis à região assinada

- **Entrada:** políticas, [vetores v1](../contracts/vectors/signed/) congelados e [binding v2](../contracts/v2/). **Entrega:** perfis ES256, ML-DSA-65 puro e DUAL no JWS General JSON; ES256 equivalente (ECDSA P-256/SHA-256) em XML Signature sobre `SignedInfo` com referência ao Body no SOAP. As entradas assinadas em DUAL compartilham payload, não o header protegido. Preservar preimages v1 para reprodução, não reaproveitá-los no v2.
- **Aceite:** `signers` protegido e `signatures` correspondem exatamente a perfil, ordem (ECDSA antes de ML-DSA), algoritmo e chave autorizados; sem pré-hash próprio nem verificação parcial.
- **Verificação/evidência:** comparar bytes com o corpus, verificar mensagens históricas no contexto do vetor e mensagens novas com verificador independente. Por formato e classe de mensagem, remover/invalidar cada assinatura, trocar ordem, algoritmo e `keyId`; registrar caso, digest canônico e decisão. Não distribuir confiança histórica aos serviços.

### S3-04 — Selecionar e observar o grupo TLS

- **Entrada:** stack direta aprovada na [ADR 0001](adr/0001-stack.md), política e credenciais. **Entrega:** parametrizar cliente/listener em cada enlace para um único grupo por execução; observar o objeto TLS vivo da troca nas duas pontas.
- **Aceite:** TLS 1.3, grupo exigido, `TLS_AES_256_GCM_SHA384`, certificado tradicional, cadeia/SAN válidos, sem retomada ou 0-RTT. Não usar cabeçalho ou configuração como prova.
- **Verificação/evidência:** nos três enlaces fazer POST com cada grupo; parear observações cliente/servidor pela troca. Testar certificado inválido, identidade incompatível e grupos disjuntos (T08); registrar falha explícita sem nova tentativa mais fraca nem efeito no serviço.

### S3-05 — Integrar os dois contratos REST

- **Entrada:** S3-02–04, [OpenAPI v2](../contracts/v2/rest.yaml) e workers de custódia. **Entrega:** criação/consulta e submissão/consulta com o perfil do enlace nos pedidos, resultados e `ERROR` pós-autenticação.
- **Aceite:** validar tipo, rota, UUID, status/código assinado, correlação e titularidade antes de aplicar resultado. Preservar recibo `202`, `404/NOT_FOUND` autenticado e digest lógico de replay.
- **Verificação/evidência:** executar as seis células REST do escopo nos dois serviços. Incluir JSON duplicado, adulteração, expiração, contexto/chave indevidos, negativos DUAL em pedido/retorno/erro e T08. Confrontar recibos, projeção e lançamentos antes/depois; registrar IDs de caso, decisões, mecanismos verificados e contagens.

### S3-06 — Integrar SOAP 1.2

- **Entrada:** S3-05, [WSDL v2 e contrato WS-Security](../contracts/v2/), cliente da plataforma e listener do administrador. **Entrega:** `RegisterOperation`, `GetOperation`, resultados e `ERROR` em `Fault/Detail/SignedContent`, com Body inteiro autenticado.
- **Aceite:** ação coincide com tipo protegido; processar apenas o nó validado, sem reparse nem resolução externa. Antes de persistir snapshot, garantir que ACK **e** consulta caibam com a assinatura máxima do perfil e o serializador real. Preservar semântica de ausência e recuperação.
- **Verificação/evidência:** duas células clássicas SOAP e registro da incompatibilidade das células PQ. Testar fronteira de tamanho dos retornos, DTD/entidades, Body duplicado, conteúdo substituído, T05/T07/T08 e Fault adulterado. Registrar vínculo da tentativa, mecanismos e estado persistido; entrada rejeitada não cria snapshot e Fault não verificado não autoriza reenvio.

### S3-07 — Instrumentar sem iniciar o experimento

- **Entrada:** conectores reais e SPEC §7. **Entrega:** temporização monotônica separada de canonicalização, serialização, assinatura/verificação, handshake, transporte, persistência e ciclo fim a fim; geração de chave medida fora do fluxo. Registrar bytes de chave pública, assinatura e envelope, bytes/pacotes do handshake, contagem de operações/intervalo, CPU e memória por processo.
- **Aceite:** distinguir µs de primitivas e ms de conexão/fluxo, aceitação de consulta/publicação e da espera financeira; não somar percentis. Registrar regime de conexão, ambiente/versões, semente e parâmetros, `runId`, protocolo, tentativa, política prevista e mecanismos observados. Comparação futura REST/SOAP requer mesma operação lógica e payload, não comparação de funções financeiras distintas.
- **Verificação/evidência:** amostra funcional sintética de sucesso e recusa por protocolo; conferir unidades, relógio, comprimentos contra bytes emitidos, fonte de recursos e associação ao processo/conexão. Induzir discrepância esperado/observado: marcar execução inválida e conservar falha. Guardar amostra sanitizada e dicionário de medidas; sem fixar amostragem, estimar overhead ou publicar estatísticas comparativas.

### S3-08 — Integrar matriz e regressão C1

- **Entrada:** células focadas e instrumentação. **Entrega:** comando único documentado, ambiente isolado por cenário, prazos finitos e relatório por célula/enlace. **Aceite:** todas as células elegíveis do escopo com evidência positiva e negativa, sem skips; bloqueios SOAP explicitamente classificados e sem imputação. Em um fluxo misto, registrar o regime efetivo de cada enlace, não declarar assinatura PQ ponta a ponta.
- **Verificação/evidência:** repetir a suíte financeira C1 da S2-15 na revisão candidata: `SETTLED`/`MATCHED`, um débito e um crédito, rejeição/saldo insuficiente sem efeito parcial, conflito/replay, reinício e consulta antes de reenvio, lacuna sem regressão, administrador indisponível e divergência sem desfazer liquidação. Cruzar observações por mensagem e versão, verificar T05–T08/T14 conforme matriz; uma contraprova controlada (p.ex. testemunho de grupo ausente) deve dar saída não zero. Guardar separadamente relatório nominal e contraprova.

### S3-09 — Repetir sobre commit limpo e consolidar

- **Entrada:** commit S3-08 aprovado e roteiro reproduzível. **Entrega:** índice preenchido apenas com resumos sanitizados existentes e limites observados.
- **Aceite:** execução independente da matriz integral em checkout limpo do hash aprovado, saída 0, zero skips e todos os testemunhos obrigatórios; sem extrapolar para piloto, produção ou MVP.
- **Verificação/evidência:** comparar revisão/status antes e depois, versões/digests, comandos, parâmetros, códigos de saída e resultados por caso com a matriz abaixo. Registrar hash do relatório local; correção funcional requer task corretiva e nova repetição antes do fechamento documental.

## Protocolo de execução, revisão e bloqueios

Seguir o [ciclo da Sprint 2](SPRINT-2.md#arquitetura-multiagente-sequencial). Em uma branch e sequência linear, o coordenador confere branch, status, alterações preexistentes e hash anterior; passa ao executor apenas a task, entradas, arquivos permitidos, aceite, verificações e commit previsto. O executor não subdelega nem commita: devolve diff, comandos, ambiente, resultados e limites. Só então revisor distinto inspeciona e repete as verificações pertinentes, sem editar; responde `APROVADO` ou `REQUER_CORRECAO` com motivo. O mesmo executor corrige e retorna à revisão. Só o coordenador prepara o diff restrito, confere evidência, cria um commit atômico e passa seu hash à task seguinte.

Falha, timeout, skip obrigatório, mecanismo não observado, falta de recurso ou efeito duplicado bloqueiam a task e suas dependentes. Registrar diagnóstico reproduzível e requisito afetado. Não substituir execução por mock ou resultado histórico. Mudança com impacto exige decisão conforme o escopo; correção pós-commit tem task própria, sem reescrever histórico. Relatórios brutos ficam fora da árvore.

## Matriz de encerramento — evidências esperadas

No início da sprint, todas as evidências abaixo estavam pendentes. A tabela preserva os testemunhos exigidos no plano original; os resultados observados estão no [encerramento da Sprint 3](sprint-3/README.md#encerramento-da-sprint-3).

| Entrega | Tasks | SPEC | Testemunho exigido |
|---|---|---|---|
| Baseline e compatibilidade | S3-01/03/08 | §§4–5, T14 | Referência congelada, comparação de bytes e assinaturas por interface e classe de mensagem |
| Isolamento de políticas, identidades e chaves | S3-02/05/06 | §5, T05/T08 | Seleção local por direção; casos cruzados recusados antes de efeito |
| Configurações elegíveis REST/SOAP | S3-03/04/05/06/08 | §§4–5, T14 | Pedidos, respostas, erros, ambos os lados da conexão do POST; SOAP PQ explicitamente bloqueado |
| Rejeições | S3-03/04/05/06/08 | §8, T05/T06/T07/T08 | Decisão por caso e estado antes/depois; JWS DUAL incompleto ou inválido em C3 e C6 |
| Regressão financeira C1 | S3-08 | §§3–6, T01–T04/T09/T12/T13 (recorte C1) | Histórico, recibos, recuperação, lançamentos e conciliação das sete suítes |
| Preparação das medidas | S3-07/08 | §7 | Manifesto, amostras identificadas, unidades, fonte e divergência detectada |
| Reprodutibilidade | S3-08/09 | §§8–9 | Contraprova, repetição limpa e índice com proveniência por célula |
