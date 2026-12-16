# Especificação técnica — Crypto-Agile Financial Integrations

**Status:** especificação para implementação do MVP. **Versão:** 0.2. **Data:** 2026-12-02.

Este documento detalha o [README](README.md) e define comportamentos, contratos e critérios de conclusão. A [Sprint 1](docs/sprint-1/README.md) entregou contratos, vetores e provas isoladas; a [Sprint 2](docs/sprint-2/README.md) integrou e reproduziu em laboratório o fluxo e os serviços no perfil C1. As demais configurações e o aceite integral do MVP permanecem pendentes. Alterações que afetem contratos, segurança ou resultados experimentais devem atualizar esta especificação e registrar a justificativa em uma decisão de arquitetura (ADR).

## 1. Objetivo e limites

Implementar um ambiente reproduzível no qual uma gestora registra uma compra fictícia de debênture, um custodiante REST processa e simula a liquidação, e um administrador SOAP registra o resultado. A plataforma deve conciliar os registros e permitir a troca de perfis criptográficos por integração sem modificar as regras financeiras.

O MVP prevê ECDSA P-256, ML-DSA-65 e assinatura dupla no REST/JWS e ECDSA P-256 no SOAP/WS-Security. SOAP PQ é uma lacuna de compatibilidade, não um regime disponível. A avaliação prevê X25519 e X25519MLKEM768 no estabelecimento de chaves TLS 1.3; certificados e autenticação TLS permanecem tradicionais. Não inclui instituições reais, negociação, cálculo de PU a partir da taxa, HSM, interface gráfica, notificações assíncronas externas ou autenticação TLS pós-quântica.

**Invariantes:** uma instrução produz no máximo um efeito financeiro simulado; recebimento não significa aceitação; aceitação não significa liquidação; divergência de conciliação não altera o estado da liquidação; falha técnica não implica rejeição financeira; nenhum mecanismo exigido pode ser reduzido automaticamente para contornar incompatibilidade.

## 2. Arquitetura e execução

| Componente | Responsabilidade |
|---|---|
| `platform` | API da gestora, validação, persistência, orquestração, consultas, conciliação e administração de políticas. |
| `custodian-simulator` | API REST, deduplicação, aceitação/rejeição, liquidação simulada e consulta de registros. |
| `administrator-simulator` | Serviço SOAP, deduplicação, registro da operação e consulta dos dados registrados. |
| `crypto` | Provedores de assinatura e verificação, resolução de chaves e canonicalização; sem regras financeiras. |
| `transport` | Clientes/servidores TLS, configuração de grupos, identidade do par e evidência do mecanismo negociado. |
| `runner` | Gestora simulada, cenários de falha, demonstração e geração de carga. |

```mermaid
flowchart LR
    G["Gestora / runner"] -->|"REST + TLS"| P["Plataforma"]
    P -->|"REST + TLS"| C["Custodiante"]
    P -->|"SOAP + TLS"| A["Administrador"]
    P --> D[("Estado, eventos e outbox")]
    C --> DC[("Registros do custodiante")]
    A --> DA[("Registros do administrador")]
```

A plataforma pode ser um único serviço com worker interno. Os simuladores devem executar em processos separados, com armazenamento independente; podem compartilhar uma instância de banco com bases e credenciais distintas. Não introduzir broker no MVP: usar fila persistida no banco (*outbox*) e consulta periódica. Falhas de um participante não devem apagar o estado dos demais.

O ambiente de referência será Linux em contêineres, com configuração equivalente em Docker Compose. Desenvolvimento no Windows pode usar WSL2. O banco deve suportar transações, unicidade e atualização concorrente; PostgreSQL é a escolha de referência. Versões e imagens dos serviços serão fixadas após a validação da stack.

Para a persistência de laboratório C1, o [Compose S2-04](deploy/persistence/compose.yaml) fixa PostgreSQL 17.7 Bookworm Linux `amd64` por digest. A [preparação por cenário](deploy/persistence/README.md) materializa três bases e logins distintos na mesma instância, com credenciais em volumes externos ao checkout.

**Viabilidade em laboratório:** a [ADR 0001](docs/adr/0001-stack.md) registra CPython 3.13.11 com `ctypes` e OpenSSL 3.5.9 como referência. A [verificação final da Sprint 1](docs/sprint-1/evidence/final-verification.json) conferiu JCS e Exclusive XML C14N 1.0 contra bytes de referência, gerou e verificou assinaturas nos perfis `ECDSA`, `ML_DSA` e `DUAL` sobre vetores JSON/XML e observou os dois grupos TLS via API, em mTLS com terminação direta no harness. Essas provas não aprovam a stack dos serviços.

**Gate de stack dos serviços:** antes de implementar o fluxo C1, demonstrar no runtime escolhido assinatura e verificação com ambos os algoritmos e canonicalização interoperável com os parsers selecionados. Nos clientes e servidores REST/SOAP candidatos, em processos separados, demonstrar mTLS, identidade vinculada à política e controle e observação dos grupos X25519 e X25519MLKEM768 efetivamente negociados, sem fallback. O suporte não pode ser inferido da versão instalada. Registrar na ADR a linguagem, o runtime, os frameworks, clientes, servidores e bibliotecas selecionados, com suas versões, o mecanismo de observação do grupo negociado e os comandos e evidências das provas. [OpenSSL: ML-DSA](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/), [OpenSSL: configuração TLS](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/).

Não usar execução de processos de linha de comando por assinatura na aplicação ou no benchmark de primitivas. Se a terminação TLS exigir componente separado, documentar a fronteira de confiança, proteger o trecho interno e incluir seu custo nas medições; o grupo negociado deve vir do terminador, nunca de um cabeçalho fornecido pelo cliente.

**Resultado do gate S2-02/S2-03:** a [ADR 0001](docs/adr/0001-stack.md#decisão-para-os-serviços--s2-03) seleciona terminação direta nos adaptadores CPython/OpenSSL e HTTP/1.1 via h11 para REST e SOAP 1.2. O corpo bruto segue para os parsers de S2-02. As [trocas mínimas nos três enlaces](docs/sprint-2/evidence/s2-03.json) observaram os dois grupos nas duas pontas, com a suíte e os controles de sessão do §5; a [regressão dos parsers e assinaturas](docs/sprint-2/evidence/s2-03-body.json) passou na imagem do transporte. Posteriormente, o fluxo financeiro C1 e sua autorização operacional foram integrados e reproduzidos em laboratório na [Sprint 2](docs/sprint-2/README.md), com a repetição limpa registrada em [S2-15](docs/sprint-2/evidence/s2-15.json).

## 3. Modelo de domínio e persistência

### Boleta

Todos os campos abaixo são obrigatórios. Identificadores de cadastro usam de 1 a 64 caracteres ASCII (`A-Z`, `a-z`, `0-9`, `_`, `-`); nomes descritivos pertencem ao cadastro. Valores monetários e taxas usam strings decimais de escala fixa na API e tipos decimais exatos no domínio e no banco. Não usar ponto flutuante binário.

| Campo | Tipo / regra | Exemplo |
|---|---|---|
| `clientOrderId` | Identificador único por gestora; referencia a boleta de origem. | `OP-000001` |
| `portfolioId` | Carteira cadastrada e autorizada para a gestora. | `FUNDO-ALFA` |
| `operationType` / `assetType` | Valores fixos no MVP: `BUY` / `DEBENTURE`. | `BUY` / `DEBENTURE` |
| `assetId` / `issuerId` | Ativo e emissor cadastrados e relacionados. | `DEB-FICTICIA-01` / `EMISSOR-01` |
| `counterpartyId` | Contraparte cadastrada. | `INSTITUICAO-BETA` |
| `tradeDate` / `settlementDate` | Datas ISO `YYYY-MM-DD`; liquidação não anterior à negociação. | `2026-11-19` / `2026-11-20` |
| `indexer` | Valor fixo `IPCA`. | `IPCA` |
| `issueRate` / `negotiatedRate` | Spread anual sobre IPCA, em pontos percentuais, seis casas; intervalo de 0 a 100. | `6.000000` / `6.500000` |
| `quantity` | Inteiro positivo, até 999.999.999, representado como string. | `100` |
| `unitPrice` | Decimal positivo `(20,6)`, seis casas. | `980.500000` |
| `grossAmount` | Decimal positivo `(20,2)`, duas casas. | `98050.00` |
| `currency` | Valor fixo `BRL`. | `BRL` |
| `custodianId` / `administratorId` | Participantes cadastrados para a carteira. | `CUSTODIANTE-GAMA` / `ADMINISTRADOR-DELTA` |

Validar `grossAmount = round(quantity × unitPrice, 2, HALF_UP)` e rejeitar overflow. Não inferir PU pela taxa. O calendário do simulador considera apenas segunda a sexta, sem feriados; essa simplificação deve aparecer no cenário e não representar calendário de mercado. As datas do exemplo são ilustrativas; a fixture deve gerar datas válidas a partir do relógio simulado.

A plataforma atribui `operationId` (UUID), `instructionVersion = 1`, `createdAt` e `updatedAt`. A boleta é imutável no MVP: não há alteração, cancelamento ou segunda versão de uma operação. A versão permanece no contrato para evolução; valores diferentes de 1 são rejeitados. IDs de mensagens são distintos do ID da operação.

### Estados e registros

| Estado atual | Próximo estado | Condição |
|---|---|---|
| `REGISTERED` | `VALIDATED` | Validação local concluída. No caminho válido, ambos os eventos podem ser gravados na mesma transação. |
| `REGISTERED` | `REJECTED` | Falha de validação de domínio, com origem `LOCAL`. Erros de sintaxe não criam operação. |
| `VALIDATED` | `SENT` | Tentativa de envio persistida; o resultado remoto pode ainda ser desconhecido. |
| `SENT` | `RECEIVED` | Resposta verificada confirma persistência no custodiante. |
| `RECEIVED` | `ACCEPTED` ou `REJECTED` | Decisão operacional do custodiante, com motivo em caso de rejeição. |
| `ACCEPTED` | `PENDING_SETTLEMENT` | Liquidação agendada no simulador. |
| `PENDING_SETTLEMENT` | `SETTLED` ou `SETTLEMENT_FAILED` | Resultado determinístico da simulação. |

`REJECTED`, `SETTLED` e `SETTLEMENT_FAILED` são terminais. Timeout mantém o último estado financeiro conhecido e marca a entrega como `UNKNOWN`; não cria rejeição. Respostas de consulta incluem sequência crescente e histórico de eventos do custodiante, permitindo reconstruir estados intermediários após queda. Ignorar eventos já aplicados; rejeitar regressões, lacunas não resolvidas e transições inválidas.

Manter `deliveryStatus` (`PENDING`, `UNKNOWN`, `CONFIRMED`, `BLOCKED`) por destinatário e `reconciliationStatus` (`NOT_READY`, `MATCHED`, `DIVERGENT`) separados do estado financeiro. O administrador recebe uma instrução de registro após o estado terminal do custodiante; indisponibilidade do administrador mantém a conciliação em `NOT_READY` e a atualização pendente.

| Registro persistido | Conteúdo e restrições |
|---|---|
| `operations` | Boleta imutável, estados e versão de concorrência; unicidade `(managerId, clientOrderId)`. |
| `operation_events` | Sequência por operação, origem, estado anterior/novo, motivo e horário; append-only pela aplicação. |
| `outbox` | Destinatário, tipo, payload, identidade lógica, envelope preparado, tentativas e próxima execução. Gravação atômica com a mudança que exige envio. |
| `inbox` | Emissor, destinatário, tipo, operação, versão, digest do conteúdo de negócio e resultado; chave única de deduplicação. |
| `message_receipts` | `messageId`, digest do envelope verificado, resultado e horário; detecta reutilização conflitante de ID. |
| `policies` / `key_registry` | Versões imutáveis de políticas, metadados e chaves públicas; referências às privadas, nunca seu conteúdo. |
| `reconciliation_results` | Snapshots comparados, revisão dos registros e divergências por campo. |
| `custody_snapshots` / `reconciliation_jobs` | Revisões REST completas aceitas e trabalho durável por operação/versão, ligado ao snapshot terminal. |

Aplicar deduplicação, efeito de negócio e registro do resultado na mesma transação no destinatário. Usar restrições de unicidade e controle concorrente; uma verificação prévia isolada não evita corrida. Na liquidação, gravar débito de caixa e crédito de ativos de forma atômica, com unicidade por operação e tipo de lançamento. Após reinício, reconstruir o trabalho a partir do estado persistido.

No [simulador C1 do custodiante](deploy/custodian/README.md#decisão-e-liquidação--s2-08), caixa por carteira/moeda, posição por carteira/ativo, lançamentos e eventos remotos vivem na base `custodian`. O débito, o crédito e o evento terminal são confirmados em uma só transação; `SETTLEMENT_FAILED` por saldo insuficiente não grava lançamentos. Uma instrução repetida conserva o recibo `202 RECEIVED` original; novas consultas assinam o estado e histórico atuais, inclusive motivo/origem quando aplicáveis.

No [worker C1 da plataforma](deploy/platform/README.md#envio-e-acompanhamento-rest--s2-09), a base `platform` persiste o envelope e a primeira tentativa na mesma transação que avança para `SENT`, antes de abrir a conexão ao custodiante. `202 RECEIVED` confirmado produz somente a transição de recebimento e confirma a entrega. Como esse recibo não contém ID nem hora do evento remoto, a projeção dá ao recibo ID e hora locais com origem `CUSTODIAN` e conserva o primeiro fato remoto separadamente quando uma consulta o trouxer. Novos fatos são aplicados em ordem, com sequência local própria e em uma única transação por resposta verificada; lacuna, regressão ou conflito no prefixo mantém a projeção anterior.

As respostas REST verificadas e correlacionadas do custodiante usam a mesma unicidade de `messageId` em `message_receipts` que os pedidos recebidos da gestora. O recibo de resposta guarda SHA-256 dos bytes recebidos, horário e apenas metadados de resultado (tipo, status, operação, correlação e código se houver erro), sem copiar envelope ou payload. Registrar o recibo e aplicar o resultado é atômico; repetição byte a byte de resposta já aplicada não reaplica efeito, e reutilização conflitante do ID é recusada antes da projeção.

Na S2-12, aplicar um **novo** fato terminal autenticado do custodiante, inclusive pela recuperação de histórico, grava a intenção `REGISTER_OPERATION` na mesma transação que o recibo REST, os fatos e a projeção. O payload copia a boleta imutável, a gestora e o estado/motivo/origem terminais; a sequência é a do custodiante, como texto decimal canônico no SOAP, não a sequência local. Rejeição local não cria esta intenção. A entrega SOAP fica na linha própria da outbox; `deliveryStatus` da API REST conserva a projeção de entrega ao custodiante. Perda, bloqueio ou confirmação de publicação SOAP não alteram fatos financeiros, eventos, `updatedAt` nem o resultado de conciliação. A migração 005 não retropreenche projeções já terminais: a S2-11 permitia registro externo e não gravava intenção atômica na plataforma. O registro independente continua consultável, sem prometer retroentrega nem presumir ausência.

Desde a S2-13, cada revisão observada em `QUERY_INSTRUCTION_RESULT` completo e aceito é preservada com seu histórico próprio, desfecho e recibo autenticado, na transação da projeção. O primeiro terminal aceito também cria trabalho de conciliação. A migração 006 não reconstrói snapshots históricos a partir da boleta, intenção SOAP ou eventos locais: um terminal anterior sem o snapshot REST capturado fica `NOT_READY`, sem afirmar ausência remota. Rejeição local não tem snapshot de custódia nem cria trabalho.

## 4. Contratos de integração

Na [plataforma C1 da S2-06](deploy/platform/README.md), o login `platform` grava recibo, boleta,
eventos e intenção em uma transação PostgreSQL. O resultado de criação usa a decisão inicial;
a consulta autenticada lê o histórico atual. A migração se aplica apenas à base da plataforma.
A [verificação com conexões concorrentes](docs/sprint-2/evidence/s2-06.json) cobre esses dois POSTs.
Em consulta já autenticada, divergência entre UUID da rota e UUID assinado retorna `400`
com `ERROR/INVALID_SCHEMA` correlacionado à mensagem e ao UUID protegidos, antes da consulta de titularidade.

A [baseline congelada da Sprint 1](docs/sprint-1/evidence/registro.md#congelamento-e-compatibilidade) é a referência **v1** reproduzida em C1 histórico: [OpenAPI REST](contracts/openapi/), [WSDL/XSD SOAP](contracts/soap/) e vetores. A tabela a seguir descreve v1. O [binding v2](contracts/v2/) é a referência principal do experimento conforme a [ADR 0002](docs/adr/0002-formatos-migracao.md): altera corpo/tipo de mídia REST e proteção SOAP, prefixo `/v2` no REST e caminho `/v2/soap` e ação `urn:cafi:administrator:v2:*` no SOAP. Preserva contratos de domínio, status, correlação e versão lógica `1.0`; no SOAP, o `ERROR` v2 está em `Fault/Detail/SignedContent`. Novas incompatibilidades exigem migração explícita, vetores e regressão. Rejeitar campos desconhecidos ou duplicados e tipos ou versões não suportados. Usar UTF-8, timestamps UTC em RFC 3339 e identificadores UUID para mensagens e operações.

| Interface | Operação | Resultado |
|---|---|---|
| Plataforma REST | `POST /v1/operations` | `CREATE_OPERATION` assinado; `201` no primeiro registro, inclusive se persistido como `REJECTED` com origem `LOCAL`; `200` no reenvio idempotente. Ambos devolvem `CREATE_OPERATION_RESULT` e `Location`. |
| Plataforma REST | `POST /v1/operations/{operationId}/status-queries` | `QUERY_OPERATION`; `200` com estado, histórico, situação de entrega e conciliação. |
| Custodiante REST | `POST /v1/instructions` | `SUBMIT_INSTRUCTION`; `202` com recibo persistido. A decisão financeira é obtida por consulta. |
| Custodiante REST | `POST /v1/instructions/{operationId}/status-queries` | `QUERY_INSTRUCTION`; `200` com snapshot, sequência e eventos, ou `404` autenticado. |
| Administrador SOAP 1.2 | `RegisterOperation` | `REGISTER_OPERATION`; registra snapshot terminal e devolve confirmação assinada. |
| Administrador SOAP 1.2 | `GetOperation` | `QUERY_ADMIN_RECORD`; devolve o snapshot registrado ou ausência autenticada. |

No [custodiante C1 da S2-07](deploy/custodian/README.md), o `202 RECEIVED` é emitido após commit de inbox, evento remoto de sequência 1 e recibo da tentativa. O erro assinado `IDEMPOTENCY_CONFLICT` distingue na mensagem a reutilização do ID de transporte (`MESSAGE_ID_REUSED`) do conflito de negócio (`BUSINESS_DIGEST_MISMATCH`).

No [administrador C1 da S2-11](deploy/administrator/README.md), o `200` de `RegisterOperation` confirma apenas o registro do snapshot terminal imutável. Inbox, snapshot e recibo são gravados no mesmo commit na base independente `administrator`. SOAP mantém `Sequence` como inteiro positivo no contrato, em léxico decimal canônico sem zeros à esquerda. Internamente, a projeção, o preimage JCS e o JSONB de snapshot/recibo conservam os dígitos em texto, sem o teto de conversão do Python ou do `numeric` PostgreSQL; o schema lógico SOAP valida o inteiro exato com `Decimal`. Isso não altera o tipo `sequence` dos contratos JSON, a escala dos campos financeiros, as versões C1 ou o limite de 256 KiB de cada envelope. Uma consulta nova lê o registro atual; `NOT_FOUND` vai no `ERROR` assinado em `Fault/Detail/Message`. No binding de laboratório, Faults de remetente usam HTTP 400 e falha de banco usa HTTP 500; status e elementos externos do Fault não determinam o código de aplicação.

Antes de inserir o primeiro snapshot SOAP, exigir que **ambas** as respostas de sucesso (`REGISTER_OPERATION_RESULT` e `QUERY_ADMIN_RECORD_RESULT`) caibam, cada uma, em 262.144 bytes. Medir o corpo no mesmo serializador da emissão, com o snapshot real (inclusive escapes UTF-8 e campos opcionais), UUIDs canônicos com 36 caracteres, timestamps UTC com seis casas e a assinatura máxima C1 (72 bytes DER, 96 em Base64). Não há teto fixo de dígitos para `Sequence`: a decisão depende do envelope de saída, não do tamanho da requisição nem da assinatura específica sorteada. Caso não caiba, persistir só o recibo do Fault `INVALID_BUSINESS` / `SNAPSHOT_RESPONSE_TOO_LARGE`, assinado e não retentável, sem snapshot nem inbox. O replay exato reutiliza esse resultado e recebe nova assinatura; consulta nova confirma a ausência autenticada.

Consultas usam POST para transportar contexto assinado. Caminho REST e ação SOAP devem corresponder ao tipo e ao identificador protegidos pela assinatura. Não confiar em parâmetros externos ao conteúdo assinado. Respostas de negócio contêm `requestMessageId`, `operationId`, `instructionVersion`, sequência, estado, motivo quando aplicável e snapshot da boleta quando necessário. O destinatário confere a correlação antes de atualizar seu estado.

Erros posteriores à autenticação usam o envelope assinado `ERROR`, com `{code, message, correlationId, retryable, details}` no payload. Em REST, o corpo é o envelope; em SOAP, o envelope fica em `Fault/Detail/Message`. O `Code` e o `Reason` externos do Fault não substituem o erro assinado. Em REST, aplicar `400` para esquema inválido, `401` para ausência/falha de autenticação, `403` para autorização, `404` para ausência, `409` para conflito, `422` para regra de negócio não processável (na criação, sem registro), `429` para limite e `503` para indisponibilidade. Rejeição local persistida é resultado de criação, não erro `422`. Não expor stack trace ou material criptográfico. Respostas de negócio são assinadas; falhas de handshake ou parsing podem impedir uma resposta assinada e jamais justificam mudança de estado financeiro remoto.

### Idempotência e recuperação

Na criação, a identidade lógica é `(managerId, clientOrderId)`; nas instruções, `(senderId, recipientId, messageType, operationId, instructionVersion)`. O digest é SHA-256 do modelo de negócio normalizado em JCS, incluindo referências operacionais, mas excluindo timestamps de transporte, assinatura, `messageId` e política. Payload igual devolve o resultado existente; payload diferente para a mesma identidade gera `IDEMPOTENCY_CONFLICT`. Esse digest auxilia deduplicação, não substitui assinatura.

Essa deduplicação lógica aplica-se apenas a comandos que alteram registros. Cada consulta usa novo `messageId` e lê o estado atual; não reutilizar resultado de consulta por operação e versão. A repetição exata de uma consulta pode devolver sua resposta anterior enquanto válida, mas uma nova consulta deve produzir um snapshot atualizado. Em respostas idempotentes a comandos, preservar o resultado de negócio e gerar envelope de resposta com correlação, validade e política de saída atuais.

Verificar autenticação, validade e autorização antes de consultar resultados idempotentes. Uma nova tentativa pode usar novo `messageId`, validade e assinatura sob a política atual, preservando identidade lógica e payload. Um envelope expirado deve ser rejeitado mesmo se corresponder a processamento anterior; o emissor consulta com uma mensagem nova.

Após timeout, consultar o custodiante antes de retransmitir. Só um `NOT_FOUND` assinado permite concluir que não existe registro naquele instante; a retransmissão continua idempotente diante de corrida com o envio anterior. Falha de consulta mantém `UNKNOWN`. Repetir falhas transitórias com atrasos iniciais de 1, 2, 4, 8 e 16 s, com jitter configurável; após cinco tentativas, persistir `BLOCKED` para retomada administrativa. Não apagar mensagens bloqueadas. Falhas de assinatura, esquema e autorização exigem correção e não entram em repetição automática.

No [worker REST C1 da S2-10](deploy/platform/README.md#recuperação-rest--s2-10), uma tentativa sem desfecho após reinício é inconclusiva. A outbox preserva o trabalho e o diário retém os envelopes de envio e o vínculo de cada retransmissão com seu recibo de ausência. Somente `404/NOT_FOUND` autenticado em mTLS, assinado, válido e correlacionado à consulta autoriza um novo envio enquanto a prova está válida; ausência não altera o estado financeiro. A retransmissão consome a autorização, emite um envelope novo preservando a identidade lógica e o negócio e, se inconclusiva, volta a exigir consulta. Uma consulta completa também confirma a entrega sem o `202`; já uma lacuna não aplica sequer o prefixo novo. A outbox guarda a sequência remota anunciada e exige que uma consulta posterior a cubra com histórico contíguo; um prefixo menor não resolve a lacuna.

No recorte C1, o limite conta cinco falhas transitórias consecutivas, incluindo a falha inicial (ou a interrupção descoberta na retomada); uma ausência autorizadora não zera o contador. O quinto atraso é registrado, mas `BLOCKED` não fica elegível para uma sexta tentativa automática. Timeout, perda de conexão, `429`/`503` assinados retentáveis, lacuna e falha técnica ao aplicar a resposta são tratadas sem rejeição financeira; falha permanente de validação bloqueia sem retry. Se a entrega da instrução já foi confirmada, falha transitória de acompanhamento não desfaz essa confirmação nem autoriza novo envio.

Na migração da S2-09, se o envio preparado ainda consta como `PENDING`, a plataforma cruza o `messageId` do envelope e a operação com o recibo verificado. Erro permanente já conhecido preserva `BLOCKED` sem consulta ou reenvio; sem recibo conclusivo ou com erro retentável, a entrega fica `UNKNOWN` e exige consulta. A validade do envio e da prova de ausência limita a própria escrita TLS, inclusive o primeiro byte, sem estender o timeout da conexão nem reduzir controles C1. Se o prazo vencer antes ou durante a escrita, a autorização consumida não pode ser reaproveitada; o worker volta à recuperação por consulta.

Na preparação da migração operacional, as APIs aditivas do diário S4-04 registram os bytes originais também das consultas, `attemptId`, integração/direção, binding, versão da política, digest do negócio JCS e correlação, sem tentar extrair v2 pelo parser v1 da migração 004. Uma tentativa preparada é imutável; metadados ausentes em linhas históricas não são inferidos. Para reemitir após `UNKNOWN`, o store exige recibo previamente verificado de ausência, ligado ao ID da consulta concluída, operação, destinatário e tipo; prazo válido no relógio do banco, consumo transacional e unicidade da autorização. A consulta inconclusiva ou ausência expirou: não há reenvio. A nova preparação guarda bytes e `messageId` novos; o digest do negócio da intenção persistida permanece igual. Os workers usam essa interface na integração S4-07. As verificações em PostgreSQL/TLS e seus limites constam na [evidência local](docs/sprint-4/evidence/s4-07-local.md).

`finish_verified` preserva os bytes da resposta, o binding e a versão dela na mesma transação do recibo verificado e do efeito, sem inferir esses dados da requisição. Exige digest e correlação coincidentes com o recibo; não é substituto para verificação de assinatura e admissão pelo conector. Tentativa versionada concluída é imutável. Uma nova consulta invalida a autorização ainda não consumida; se falhar, não permite recuperar o direito de reenvio anterior.

O [worker SOAP da S2-12](deploy/platform/README.md#atualização-e-leitura-soap--s2-12) grava o início da tentativa antes de abrir mTLS e grava o ID/envelope assinado de `RegisterOperation` antes de escrever no canal. Após interrupção ou falha transitória, consulta com novo ID. `GetOperation` recupera a confirmação só se o snapshot verificado corresponder integralmente à intenção. Apenas a ausência `NOT_FOUND` assinada, válida, correlacionada à consulta `UNKNOWN` e não retentável autoriza uma nova preparação; a prova é de uso único e limita o prazo de escrita como no REST. A reemissão não altera identidade lógica nem negócio. Falha transitória de consulta mantém `UNKNOWN`; Faults de indisponibilidade/limite assinados e retentáveis são tratados como transitórios. Falha permanente ou cinco falhas transitórias consecutivas preservam `BLOCKED`, sem sexta tentativa automática. O recibo SOAP usa a mesma reserva de IDs da plataforma; o desfecho da tentativa e o recibo são atômicos.

As consultas de acompanhamento usam intervalo inicial de 1 s. Timeout de conexão: 3 s; timeout total: 10 s. Todos esses parâmetros são configuráveis e registrados nos experimentos. O limite de consultas de uma execução de demonstração é separado da data de liquidação: esgotá-lo não transforma uma operação pendente em falha financeira.

## 5. Proteção criptográfica

### Identidade, envelope e assinatura

Usar mTLS com CA local de laboratório, verificação de cadeia e nome do servidor e certificados individuais por participante. Vincular a identidade autenticada ao `senderId` e às permissões de carteira e ação. A plataforma assina como plataforma nos conectores, preservando `managerId` no payload; não representa a assinatura da gestora como assinatura ponta a ponta até o administrador. A plataforma é uma fronteira de confiança explícita.

O envelope **v1** possui `protected`, `payload` e `signatures`. O bloco `protected` contém `schemaVersion`, `messageId`, `messageType`, `senderId`, `recipientId`, `environment`, `operationId` quando já existente, `instructionVersion`, `issuedAt`, `expiresAt`, `policyVersion`, `signatureProfile`, `canonicalization` e `signers` (lista ordenada de algoritmo e `keyId`). Respostas incluem `requestMessageId` nesse bloco. Na criação, a operação ainda não tem UUID; sua identidade é `clientOrderId` no payload. As regras de obrigatoriedade são específicas por tipo e não aceitam `null` como substituto de campo ausente. A tabela e as regras de representação a seguir preservam os bytes históricos v1.

Cada assinatura cobre integralmente o conteúdo protegido e o payload. A lista de signatários também é assinada; não aceitar algoritmo ou chave fornecidos somente fora dessa região. `signatures` contém uma entrada por signatário, com assinatura em Base64 padrão com padding, sem quebras. O receptor exige correspondência exata entre lista, perfil e política local.

| Aspecto | Regra de implementação |
|---|---|
| JSON | Assinar os bytes UTF-8 de JCS aplicado a `{protected, payload}`. Rejeitar propriedades duplicadas antes da canonicalização. Decimais financeiros permanecem strings. |
| XML | Um único `SignedContent` contém `Protected` e `Payload` no namespace `urn:cafi:v1`; assinaturas ficam como elementos irmãos. Canonicalizar o elemento inteiro com Exclusive XML C14N 1.0, sem comentários e sem lista adicional de prefixos. |
| ECDSA | P-256 com SHA-256; assinatura ASN.1 DER gerada/verificada pela biblioteca. Não confundir com representação concatenada `r || s`. |
| ML-DSA | ML-DSA-65 no modo puro, com contexto vazio; usar a API de mensagem completa, sem pré-hash próprio nem chamada de interface interna. |
| Perfil duplo | Duas assinaturas independentes sobre os mesmos bytes: ECDSA e ML-DSA. Ambas devem ser válidas e autorizadas; ausência ou falha de uma rejeita a mensagem inteira. |

JCS segue a [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html); XML segue a [Exclusive XML Canonicalization 1.0](https://www.w3.org/TR/xml-exc-c14n/); ML-DSA segue o [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). O envelope é um contrato experimental da aplicação, sem alegação de compatibilidade JWS ou WS-Security. As primitivas e a canonicalização devem vir de bibliotecas; não implementar algoritmos criptográficos próprios.

No XML, exigir estrutura e ordem do XSD, um único Body e um único `SignedContent` no caminho esperado. Desabilitar DTD, entidades externas, XInclude e resolução externa de esquemas. Não procurar conteúdo por IDs ou XPath arbitrários recebidos. A aplicação deve processar o mesmo nó verificado, evitando substituição por outro elemento. Não remover whitespace nem reserializar a árvore antes de verificar; o emissor deve evitar indentação dentro do conteúdo assinado. Manter vetores de teste para prefixos, namespaces, atributos e caracteres escapados.

Limites iniciais: 256 KiB por mensagem recebida, profundidade máxima 32 e exatamente uma ou duas assinaturas conforme o perfil. Os limites incluem envelopes e são aplicados antes de operações caras. Cabeçalhos SOAP não assinados não podem alterar regras de negócio ou destino.

Validade padrão de mensagem: 120 s; tolerância máxima de relógio: 5 s. Exigir `issuedAt <= agora + tolerância`, `expiresAt >= agora - tolerância` e `0 < expiresAt - issuedAt <= 120 s`. O relógio de segurança usa UTC real injetável em testes; o relógio financeiro simulado é independente. Registrar IDs recebidos e manter as chaves de idempotência por toda a vida da base do experimento, inclusive após expiração de envelopes.

### Proteção v2 nos conectores

- **REST/JWS General JSON:** inclusive nos perfis simples. Cada assinatura cobre os segmentos Base64url recebidos de seu header protegido (`alg`, `kid`, `typ`) e do payload comum. O emissor usa JCS para `{protected, payload}`; o receptor não o reconstrói antes de verificar. Perfil e manifesto ordenado ficam dentro do payload assinado. Rejeitar duplicatas internas/externas e preservar strings financeiras. `ES256` usa `r || s` de 64 B. `ML-DSA-65` (RFC 9964) usa assinatura bruta de 3309 B, modo puro, contexto vazio.
- **DUAL no REST:** duas assinaturas independentes, não algoritmo composto. Exatamente `ES256` e `ML-DSA-65`, nessa ordem, com chaves autorizadas e todas as assinaturas válidas. O manifesto/perfil declarado precisa corresponder à política local, que não é deduzida da mensagem. Rejeitar perfil duplo em participante exclusivamente clássico, mesmo se a assinatura ES256 for válida; aceitar ECDSA simples somente quando a política a exige.
- **SOAP/WS-Security:** permitir somente ECDSA P-256/SHA-256 em `ds:Signature` dentro de `wsse:Security`. Validar a única `Reference #body`, o digest SHA-256 do Body real (inclusive Fault) e a assinatura de `SignedInfo`, com Exclusive C14N sem comentários. Não resolver referências externas nem chave recebida. Processar exatamente o `SignedContent` descendente do Body autenticado e validar a correspondência com a ação. O cálculo de admissão de snapshot em v2 usa o mesmo serializador WS-Security das respostas, com assinatura de largura fixa. SOAP PQ/duplo e variantes de tokens/WS-Policy não são suportados neste perfil.
- **Política e efeitos:** a configuração local vincula formato e perfil à integração e signatários a cada direção; identidade mTLS, autorização, validade e correlação não se alteram. Não tentar formato ou assinatura alternativos em caso de erro. Autenticar antes de consultar recibos ou aplicar efeito. O provisionamento estático v2 não é uma migração em execução; reter bytes históricos e usar o procedimento abaixo para troca operacional.

A [sondagem offline SOAP ML-DSA-65](scripts/verify-soap-pq/README.md) com SignXML 5.4.0 reavalia apenas a aceitação da URI e a forma XMLDSig do Body de consulta e do Fault; não altera o perfil permitido acima nem os contratos/vetores v2. Faltam verificador XMLDSig independente executado localmente e integração nos serviços em ambos os sentidos antes de classificar SOAP PQ como disponível. Ver a [reavaliação na ADR 0002](docs/adr/0002-formatos-migracao.md#provas-e-limites-da-decisão).

Na emissão v2, o serializador JWS recusa perfil incompatível com a quantidade, ordem ou unicidade dos signatários e recusa assinatura fora das larguras brutas ES256 (64 B) e ML-DSA-65 (3309 B); o serializador WS-Security recusa `SignatureValue` ECDSA fora de 64 B. Essas verificações locais não substituem as verificações de entrada, nem mudam o wire ou os preimages v1. A prova isolada S3-03 compara os 27 preimages históricos com o corpus congelado e exercita pedidos, resultados e erros v2 com chaves efêmeras, sem alegar aceite dos serviços ou das células TLS.

### TLS, políticas e chaves

Para `CREATE_OPERATION_RESULT`, a correlação da tentativa inclui o digest SHA-256 da boleta em JCS; a boleta integral no snapshot deve corresponder à enviada. Em REST, conferir o código assinado contra o status também na recepção: `FORBIDDEN` corresponde exclusivamente a `403`, e `NOT_FOUND` a `404`.

Na implementação C1 v1, a [fronteira de segurança](docs/sprint-2/c1.md) usa a identidade observada na própria conexão e uma política local por direção. Antes de liberar o pedido, o adaptador verifica o escopo `(managerId, portfolioId)` declarado ou persistido. Uma consulta por UUID lê somente metadados de titularidade nessa etapa; ausência e carteira proibida têm saídas distintas, restritas a erro assinado. A mesma verificação precede cada replay. O endpoint continua responsável pela transação, digest e resultado idempotente. Ver [ADR 0001](docs/adr/0001-stack.md).

No enlace REST de saída, a plataforma prepara a assinatura usando sua credencial local desse enlace; isso não autentica o destinatário. Somente transmite após o mTLS C1 autenticar `custodian.cafi.test` e confirmar a chave TLS local vinculada no preparo. As credenciais dos dois enlaces ficam em volumes distintos. O `managerId` continua no negócio assinado; além da correlação e do escopo, a projeção compara integralmente a boleta assinada da consulta à boleta imutável local.

No listener SOAP da S2-11, a ação SOAP 1.2 deve coincidir com o tipo assinado e a boleta deve destinar-se a este administrador. Antes de ler recibos ou snapshots de negócio, o simulador cruza a política C1 com a carteira declarada e/ou persistida e com o vínculo ativo no catálogo local; ausência requer ao menos um escopo ativo. O mapeamento do pedido provém do nó `SignedContent` já verificado, não de um novo parse do XML. Não se aceita cabeçalho `SOAPAction` de SOAP 1.1 como ação alternativa. A resposta usa a identidade independente do administrador e o contexto protegido da tentativa, inclusive no replay.

No cliente SOAP da S2-12, a plataforma usa credenciais próprias do enlace e autentica `administrator.cafi.test` em mTLS direto TLS 1.3/X25519. Valida a forma HTTP/SOAP esperada, XSD, o conteúdo ECDSA, contexto, validade, versão, escopo e correlação da tentativa. `RegisterOperation` só confirma o snapshot integral enviado. `GetOperation` independente usa o escopo da operação local e verifica o registro devolvido, mas não o filtra pela igualdade com a boleta/intenção: diferenças válidas são insumo da conciliação, não confirmação de entrega. O código retentável ou de ausência vem exclusivamente do `ERROR` assinado; `Fault/Code`, `Fault/Reason` e o status HTTP não determinam a decisão de negócio. Não se cria endpoint REST nem comparador neste recorte.

TLS deve aceitar apenas versão 1.3, com grupo X25519 ou X25519MLKEM768 conforme política, sem fallback. Fixar a mesma suíte simétrica nas comparações; usar `TLS_AES_256_GCM_SHA384` como referência se suportada em todos os componentes. Registrar grupo, suíte, versão TLS e algoritmo do certificado efetivamente usados. Desabilitar 0-RTT; retomada de sessão permanece desabilitada nos experimentos.

| Campo da política | Regra |
|---|---|
| `integrationId`, `version` | Integração e versão monotônica imutável. Cada direção define emissor e destinatário autorizados. |
| `tlsGroup`, `signatureProfile`, binding | Grupo exigido, binding local por integração e perfil dentre os elegíveis para esse binding. |
| `signingKeyIds`, `trustedKeyIds` | Chaves de emissão e conjunto autorizado de verificação por participante e algoritmo. |
| `activateAt`, `previousVersion`, `acceptPreviousUntil` | Instante de ativação e janela explícita para a versão anterior. |
| `maxMessageAgeSeconds`, `clockSkewSeconds` | Limites de validade, consistentes nos dois lados. |

O receptor escolhe políticas a partir da integração autenticada; `policyVersion` na mensagem apenas referencia uma versão permitida. Nunca carregar confiança a partir de uma chave pública ou URL enviada na mensagem. Registrar chaves públicas previamente, vinculadas a participante, algoritmo, uso, validade e estado (`ACTIVE`, `VERIFY_ONLY`, `REVOKED`). Chaves revogadas são rejeitadas imediatamente, inclusive dentro de janela de transição.

Na S3-02, o provisionamento estático opcional registra `integrationId`, as direções `request`/`response`, versão `1`, binding/perfil, identidades, ambiente, ações, carteiras e IDs de chaves por direção em `public.json` local. O serviço seleciona a direção a partir do enlace configurado, não de `policyVersion` ou `kid` recebido. O registro público é carregado antes das tentativas; a emissão exige chave `ACTIVE` do emissor e algoritmo provisionados, e a verificação reavalia uso, validade e estado em cada tentativa. A configuração histórica em lista ou `{wireProfile, keys}` continua legível para reproduzir v1 e a referência preparatória v2; não é um mecanismo de negociação ou ativação. A versão estática `1` e X25519 permanecem os únicos valores operacionais desse recorte; grupos híbridos e janelas de transição exigem as tasks posteriores.

Na S3-04, o provisionador offline aceita `CAFI_TLS_GROUP=X25519` (padrão histórico) ou `X25519MLKEM768` para **um enlace inteiro**; um volume novo fixa o mesmo grupo nas duas direções em ambas as pontas. O contexto OpenSSL limita o handshake a esse único grupo e `SSL_get0_group_name` observa o grupo da sessão viva em cliente e servidor, junto de TLS 1.3, suíte, cadeia/SAN, perfil do certificado e controles de sessão. A fronteira de mensagem compara a observação com a política local; configuração ausente no formato histórico continua X25519. Grupos diferentes entre direções ou tentativa de reutilizar volume com outro grupo falham antes do envio. Isto não é ativação de política em trânsito nem prova das células financeiras C4–C6: a task exercita POSTs sintéticos sobre os três enlaces, sem handlers de negócio.

Gerar chaves com o gerador seguro da biblioteca. Privadas devem ficar em arquivos de segredo com acesso restrito ao processo, montados fora do repositório. Não reutilizar a chave de certificado TLS como chave de assinatura de mensagem. Não versionar privadas, senhas ou volumes de banco; fornecer apenas geradores e exemplos sem segredos.

### Migração e rotação

No laboratório S4-07, a admissão de uma requisição e a emissão da resposta consultam a política local do enlace separadamente. O diário registra o binding, a versão e os bytes de cada direção. Uma tentativa bloqueada só volta a `UNKNOWN` mediante consumo único do pedido administrativo para a tentativa que a bloqueou. O worker consulta antes de qualquer reenvio. O [controle de acesso e a resolução pelos serviços](docs/adr/0002-formatos-migracao.md#resolução-nos-serviços-financeiros--s4-07) descrevem como reproduzir essa separação de credenciais.

1. Preparar nova política e chaves públicas em ambos os pares; validar capacidade de assinatura, verificação e handshake antes da ativação. Exigir confirmação dos participantes. Falha nessa fase mantém a política vigente e é registrada.
2. Agendar ativação com antecedência e persistir a versão. Na ativação, novas mensagens usam a nova política; cada envelope fixa sua versão durante toda a tentativa. Workers não alteram envelopes parcialmente preparados.
3. Fechar pools antigos para novas requisições e abrir conexões com o novo grupo. Permitir somente requisições já em execução nas conexões antigas, por no máximo o timeout total. Aplicar a mesma regra no receptor. Durante a transição, usar listeners/pools separados por política quando a biblioteca não permitir esse isolamento.

4. Aceitar a política anterior por uma janela explícita inicial de 130 s, apenas para envelopes emitidos antes de `activateAt` (com tolerância de relógio), ainda válidos e com chaves não revogadas. Novos envios na política antiga são rejeitados. A janela não é uma negociação de fallback.
5. Encerrar conexões antigas e remover a aceitação anterior no prazo. Mensagem ainda pendente é consultada e, se necessário, reemitida sob a política nova com a mesma identidade lógica. Uma resposta deve ser assinada com a política de saída vigente; o emissor da requisição já deve ter recebido as novas chaves públicas na preparação.

Há uma exceção ao passo 5 para a gestora. Se ela terminou de enviar um `CREATE_OPERATION` sob a política anterior, perdeu a resposta no transporte e ainda desconhece o `operationId`, a consulta de estado não tem UUID para endereçar. Ao constatar a ativação da política v2, a gestora pode repetir esse POST uma vez numa nova conexão autenticada. Preserva `managerId`, `clientOrderId` e a boleta integral. Usa novo `messageId`, validade e assinatura sob a política vigente. A plataforma devolve `200` com o UUID original se já criou a ordem ou `201` com o UUID da primeira criação. A gestora verifica a resposta e sua correlação com a nova tentativa. Se essa tentativa também perder a resposta, o resultado permanece inconclusivo. Com o UUID conhecido, a recuperação usa a consulta de estado. Falhas de autenticação, assinatura, autorização ou validação e respostas explícitas de erro não autorizam essa repetição. Os reenvios ao custodiante e ao administrador continuam exigindo consulta e ausência autenticada.

Na interface opt-in S4-03, `connect(..., admission=resolveLocal, group=grupoDoPool)` exige grupo local explícito para a nova sessão e observa TLS 1.3/mTLS, suíte, grupo, certificado, ausência de retomada/ticket e early data no próprio OpenSSL. O `AdmissionLink` reserva uma requisição por sessão (sem pipelining) após os cabeçalhos completos e antes do corpo no servidor, e antes da escrita no cliente, vinculando ID da conexão, horário UTC, versão local, grupo observado e prazo monotônico de timeout total. A decisão local é relida em cada admissão; mudança de versão/grupo fecha o canal antigo para novas requisições em ambas as pontas, sem segunda tentativa em grupo inferior. Apenas a troca admitida pode terminar até o prazo original; falha/timeout envenena a sessão. `PolicyConnections` registra sessões e listeners em buckets de `(integrationId, direction, peer, version, group)`, fornece checkout só do bucket atual e executa `drain()` em timer próprio e no gatilho de ativação `changed()`: fecha listener obsoleto, sessão obsoleta ociosa e sessão em trânsito no seu prazo original, mesmo sem requisição nova. A integração S4-07 resolve a política no PostgreSQL, registra sessões persistentes por versão e grupo e verifica respostas de política cruzada nos handlers. A implementação isolada de S4-03 não comprova ainda os três enlaces em carga.

A rotação segue o mesmo procedimento, mantendo o algoritmo e mudando `keyId`; a chave anterior passa a `VERIFY_ONLY` até o fim da janela. Não oferecer retorno automático para perfil mais fraco. Uma mudança administrativa posterior exige nova versão e evidência de aprovação do operador.

**Semântica operacional da Sprint 4 (S4-01):** o relógio de segurança é UTC real injetável, independente do financeiro. Para uma versão ativada em `activateAt = A` e janela anterior encerrada em `acceptPreviousUntil = U`, usar `now < A` para emissão/admissão normal da versão antiga e `now >= A` para a nova; `now < U` (U exclusivo) é condição adicional de verificação anterior, sem prorrogação por tolerância. Admitir um envelope anterior somente se `issuedAt < A + clockSkewSeconds`, emitido em tentativa preparada e admitida antes de A (ou resposta correlacionada a tal tentativa), ainda válido pelas três regras gerais de validade, pela versão/direção/escopo/assinatura e por chave não revogada; a tolerância, limitada a 5 s, não autoriza nova emissão ou admissão antiga após A. Verificar a condição temporal anterior também no teste focado com validade controlada: expiração de mensagem no teste integrado não prova o fechamento da janela. Para respostas antigas recebidas após A, somente uma troca já admitida antes de A pode consumi-las, ainda dentro de U e do timeout total; não há exceção para nova requisição. A admissão é a reserva de uma requisição autenticada na conexão após leitura completa dos cabeçalhos HTTP e antes do processamento do corpo; registrar instante e política imutáveis, impor tamanho/prazo de leitura e recusar novas admissões na sessão antiga a partir de A em ambas as pontas. Requisições admitidas podem terminar no máximo até seu timeout total, nunca até uma extensão implícita da janela.

A resolução de emissão inclui o prazo da versão vigente quando há sucessora agendada. Antes de emitir, conferir esse prazo no relógio de segurança e recusar a versão anterior se a leitura da decisão atravessou a ativação.

Uma resposta a pedido admitido antes de A usa sempre a **política de saída vigente na hora da emissão**, inclusive binding, assinatura e `keyId`; o cliente valida pela versão/direção da resposta e pela correlação com o pedido, sem exigir que o binding da resposta, a rota do pedido ou seu grupo TLS coincidam. O grupo real da sessão antiga continua observado e só é autorizado para aquela troca previamente admitida; nenhuma mensagem o transforma em grupo novo. Se a aplicação não conseguir emitir/verificar a resposta atual sobre a sessão antiga (inclusive por mudança de mídia REST ou proteção SOAP), encerra a troca sem resultado confiável e recupera por consulta nova em conexão/política atual; nunca assina resposta com versão antiga por conveniência. O roteamento do **pedido** conserva a associação publicada: v1 REST `/v1` com `application/json`, v2 REST `/v2` com `application/jose+json`; SOAP v1 `/soap` com ação `urn:cafi:administrator:v1:*`, SOAP v2 `/v2/soap` com ação `urn:cafi:administrator:v2:*`. Na janela, apenas pedidos já admitidos na rota anterior podem concluir; não converter `Content-Type` ou ação, aceitar uma rota nova com corpo antigo nem alterar contratos/vetores. Respostas e erros autenticados quando possíveis carregam o binding da saída atual na mesma troca HTTP, preservando `requestMessageId`, códigos e semântica; o cliente deve verificar a mídia/proteção da resposta pela política de saída do par, não inferi-las da rota do pedido.

Preparação exige confirmação durável de **ambos os pares por integração e direção**, capacidade e distribuição de chaves antes de agendar A; confirmação perdida, par atrasado ou reinício sem estado confirmado impedem agendar a candidata. A agenda e a ativação são persistidas monotonicamente, reavaliadas após reinício antes de qualquer admissão/emissão; não há autorização de tráfego unilateral, rollback automático, fallback de grupo/binding/perfil nem retomada de envio bloqueado sem operador autorizado. Se uma ponta estiver indisponível em A ou **depois** de A, a outra mantém a versão-alvo e falha fechada para novas trocas incompatíveis; registra convergência pendente e recupera entregas inconclusivas por consulta após restauração, sem reescrever bytes de tentativas. Reagendamento ou reparo requer nova versão e aprovação auditada, não mudança silenciosa de `activateAt` ou U.

O plano de controle é separado das APIs financeiras, restrito a uma identidade de operador em rede local. Deve permitir preparar/ativar política, registrar/revogar chave e retomar entregas bloqueadas, com auditoria de ator, alteração e resultado. Para o MVP, CLI autenticada é suficiente; não incluir essas permissões no certificado da gestora.

**Implementação isolada S4-02 (ainda sem integração dos serviços):** `c1/control.py` persiste um documento imutável por integração/versão e ACKs por par/direção vinculados ao digest do documento. A importação inicial da política v1 é ato administrativo único; a candidata seguinte precisa ser exatamente a versão sucessora da vigente. O preparo exige uma sonda confiável local que distribua as chaves públicas e comprove capacidade de assinatura, verificação e grupo TLS em **ambas as pontas e direções**; sem a sonda ou com qualquer ACK ausente não há agenda. O `schedule` exige os quatro ACKs e que A ainda esteja no futuro. A decisão é reconstituída do banco e do relógio de segurança a cada resolução, com avanço monotônico persistido para `ACTIVE` e `PREVIOUS_CLOSED`. Revogação é consultada a cada uso; chave de emissão revogada falha fechada. A aceitação da versão anterior requer admissão antes de A, `issuedAt < A + skew`, validade própria e `now < U`, sem tolerância adicional em U; chaves antigas não são novas credenciais de emissão. A CLI administrativa usa credencial de operador externa, não o certificado da gestora, e escreve auditoria inclusive para recusa/autenticação negada; não existe API financeira de controle. O laboratório S4-07 liga a sonda bilateral ao preparo e o consumidor durável de retomadas aos workers. A CLI exige uma sonda para preparar a candidata. A migração `007_policy_control.sql` não concede privilégios às identidades financeiras. Isso não modifica contratos ou vetores publicados e não demonstra T10/T11 em serviços reais.

**Identidade de banco do operador (S4-02):** o laboratório provisiona `control_operator` com senha própria, separada das credenciais dos serviços. O superusuário cadastra atores offline; o operador não pode cadastrar a si próprio e só recebe leitura de atores e privilégios limitados sobre o catálogo de controle. A identidade financeira não lê nem escreve as tabelas administrativas. Isso não substitui confirmação remota autenticada nem autoriza acesso SQL irrestrito em produção; a proteção da credencial de banco e o adaptador bilateral devem ser verificados antes de ativar políticas reais.

**Sonda de capacidade isolada (S4-02):** `prepare --probe-config` exige conexão mTLS dedicada a um listener separado. Cada ponta recebe candidato e chaves de verificação por provisionamento local; nada recebido na sonda provisiona um segredo ou escolhe política. Os signatários das duas direções provam posse das chaves sobre digest do candidato, direção e nonce, no grupo-alvo observado. O servidor só responde após validar todos os signatários do pedido; o cliente confere todos os da resposta e a correlação. Falha/mudança de digest ou A vencido não grava preparo. É uma prova de capacidade dos processos da sonda, não da instalação durável da política nos conectores financeiros nem de T10/T11.

`resume INTEGRAÇÃO TENTATIVA` aceita apenas custódia e publicação SOAP; persiste pedido único e a auditoria na mesma transação do operador. `QUEUED` significa pedido registrado, não entrega retomada. A aplicação do pedido pelo worker deve comprovar o bloqueio atual e retomar por consulta, nunca liberar reenvio por si só.

## 6. Simulação e conciliação

Fixtures definem carteira, participantes, ativo, caixa inicial, posição inicial, calendário, relógio financeiro e desfecho. O custodiante aceita a instrução ou rejeita com motivo configurado; na liquidação, verifica saldo e aplica uma única vez os lançamentos. Saldo insuficiente gera `SETTLEMENT_FAILED`, sem débito parcial. O avanço do relógio financeiro é explícito pelo runner e não exige esperar D+1 real.

Na S2-08, a [fixture sintética](fixtures/custodian/settlement.json) é inicializada antes de receber a primeira instrução. O CLI de teste não é uma rota REST: usa rede interna e credencial SCRAM próprias, não montadas pelos clientes financeiros. O relógio persistido só avança e é separado da validade C1. Cada passo do runner aplica no máximo uma transição por instrução; `PENDING_SETTLEMENT` só pode avançar em dia útil na data prevista ou depois. No modo simulado, `occurredAt` do histórico remoto é a data financeira à meia-noite UTC; o evento `SETTLED` e os lançamentos indicam a data efetiva sem mudar `boleta.settlementDate`. Não há alteração do contrato congelado.

Disponibilizar cenários determinísticos: sucesso, rejeição operacional, saldo insuficiente, resposta perdida após commit, indisponibilidade temporária, reenvio concorrente, divergência no administrador e reinício após persistência antes da confirmação. Controles de falha ficam em interface de teste isolada, indisponível para identidades financeiras.

A conciliação compara snapshots da boleta, custodiante e administrador por `operationId` e versão: carteira, ativo, quantidade, taxa negociada, PU, financeiro, moeda, data prevista e resultado de liquidação. Usar decimais exatos e distinguir data prevista da efetiva. Registro ausente gera `NOT_READY`; diferença gera `DIVERGENT` com campo e valores por origem; igualdade gera `MATCHED`. Não corrigir automaticamente registros divergentes nem marcar como liquidada uma operação apenas por estar conciliada.

Na S2-13, a plataforma compara a boleta imutável local, o snapshot terminal de custódia persistido e o retorno terminal de um **novo `GetOperation` independente**. Nem o ACK de `RegisterOperation` nem a consulta de recuperação da publicação servem como fonte. O escopo autorizado da operação local continua obrigatório em ambos os enlaces: uma carteira fora do escopo não é uma divergência aceitável. O resultado conserva os três valores originais nos campos da boleta. `state`, `reason` e `rejectionOrigin` são comparados somente entre as duas fontes remotas; o valor da gestora é `null` nas diferenças de desfecho, pois a boleta não origina esse fato. A data prevista vem de `boleta.settlementDate`; a efetiva permanece no evento de custódia e não é tratada como data prevista.

O worker lê somente a base da plataforma e o serviço SOAP, com trava de sessão por operação/versão e sem transação aberta pela rede. Recibo do `GetOperation`, resultado comparado e projeção REST são atômicos. Ausência assinada e correlacionada é uma observação `NOT_READY` persistida, com fonte do administrador ausente; enquanto não houver registro, uma consulta nova pode confirmá-lo mais tarde. Falha técnica ou resposta inválida não cria snapshot nem resultado de negócio. A conclusão é única por instrução v1, cujas fontes são imutáveis no fluxo normal. O REST mantém apenas o `reconciliationStatus` previsto no schema v1; diferenças e proveniência ficam no banco. A conciliação não altera boletas, eventos, `updatedAt`, entregas ou lançamentos. Ver [ADR 0001](docs/adr/0001-stack.md#conciliação-independente--s2-13).

Se a confirmação autenticada da publicação chegar enquanto a reconciliação aguarda após um `NOT_FOUND`, o agendador pode antecipar uma nova leitura para a mesma operação e versão. A confirmação só altera o horário do trabalho pendente. O resultado continua dependendo do próximo `GetOperation` autenticado e independente. Uma nova ausência observada em consulta iniciada após essa confirmação conserva o intervalo configurado.

## 7. Observabilidade e avaliação

Logs estruturados devem conter horário UTC, serviço, `correlationId`, `messageId`, operação, versão, participante, evento, tentativa, política, IDs de chaves, mecanismos utilizados, resultado e código de erro. Não registrar privadas, tokens ou payloads completos por padrão. Preservar histórico de estados e alterações administrativas; append-only na aplicação não equivale a armazenamento inviolável.

Expor liveness e readiness separadas; readiness verifica banco, chaves e política utilizáveis. Medir tempos com relógio monotônico e segmentar canonicalização, assinatura, verificação, serialização, transporte e persistência. Não somar percentis de segmentos para produzir um percentil fim a fim.

O protocolo de amostragem, aquecimento, carga e análise está na [metodologia do README](README.md#metodologia-de-avaliação). Comparar primeiro v1 e v2 por enlace clássico com boleta, política e TLS fixos; depois comparar perfis mantendo JWS e o transporte fixos. Executar C1–C6 REST e C1/C4 SOAP, separar conexões novas/persistentes e reproduzir os cenários elegíveis. Classificar SOAP PQ como lacuna de compatibilidade e não imputar resultados. Registrar configuração, pares e mecanismos observados; divergência invalida a execução, sem excluir silenciosamente suas falhas. Bytes do corpo podem ser observados no gate funcional; latência, vazão, recursos e continuidade sob carga exigem piloto e coleta.

A coleta final segue o recorte da [ADR 0004](docs/adr/0004-recorte-coleta-final.md): primeiro a matriz de migração (cinco repetições), depois bytes e custo de compatibilidade por célula, e por último os tempos, com 10 execuções por cenário em loopback, um cliente e host Linux `amd64` nativo. O custo de compatibilidade é reportado em quatro componentes: mudança de contrato, interoperabilidade entre bibliotecas, células bloqueadas e atrito na transição (trocas recusadas, interrompidas ou recuperadas por consulta e tempo de convergência, contados por célula pelo verificador da matriz). A grade de RTT emulado e concorrência 8/32 fica fora da série principal; se for executada, é reportada como exploratória.

Na S3-07, cada processo grava fora do wire, na linha de log da tentativa, um objeto `metrics` (`cafi-s3-07-measures/1`): segmentos monotônicos exclusivos em ns por camada, tamanhos de corpo, algoritmo, `keyId` e largura de cada assinatura, política local, TLS observado, bytes TLS do BIO de socket (`BIO_number_read`/`BIO_number_written`), segmentos e carga TCP (`TCP_INFO`; `null` com `tcpInfo: unavailable` quando a emulação amd64 trunca a estrutura, limite declarado no relatório) e CPU/memória do processo (`getrusage`, `/proc/self/statm`). Recusas sem resposta assinada registram `exchange_refused`. Primitivas e geração de chaves são medidas por comando separado, fora do fluxo. Um registro sem testemunho, ou com mecanismo, política, grupo ou largura diferentes do exigido, invalida a execução; os bytes das duas pontas da mesma conexão devem coincidir. Ver o [dicionário de medidas](docs/sprint-3/medidas.md) e a [ADR 0002](docs/adr/0002-formatos-migracao.md#fontes-de-medida-por-camada--s3-07). Essa instrumentação não fixa amostragem nem constitui coleta.

Cada execução produz manifesto com commit, ambiente, bibliotecas, políticas sem segredos, semente, relógio financeiro, carga, número de amostras e parâmetros de rede. Dados brutos devem incluir `runId`, configuração, protocolo, regime de conexão, operação medida, duração, tamanho, resultado e mecanismos observados. Registrar geração de chaves separadamente do fluxo normal, no qual chaves são reutilizadas.

No ensaio de contingência, a inspeção do contêiner deve vincular o PostgreSQL à referência fixada e ao manifesto da variante `linux/amd64` aprovada. O digest do índice multiarch sozinho ou uma inspeção apenas da imagem local não substitui esse testemunho. Ver [ADR 0006](docs/adr/0006-prontidao-postgresql-multiarch.md).

A checagem externa de carga Windows para esse ensaio usa intervalos consecutivos e registra todos os resultados, sem substituir a confirmação de exclusividade. Ver [ADR 0007](docs/adr/0007-amostragem-carga-contingencia.md).

O gate bilateral distingue a largura variável de ECDSA P-256 em DER no v1 da largura fixa `r||s` em JWS/WS-Security v2. Uma troca observada que falha em outra fonte ainda ocupa sua posição na sessão: ela não transforma a próxima troca persistente em novo handshake. Ver [ADR 0008](docs/adr/0008-fontes-binding-legado.md).

**Preparação S4-06 (sem piloto executado):** `bench/manifest.schema.json` descreve o manifesto de cada execução independente; semente do cenário e semente de intercalação ficam separadas, com reinício e verificação de readiness entre execuções. A agenda de chegadas *open-loop* é fixada por relógio monotônico e não se desloca quando o emissor atrasa; contabilizar slots ofertados, enviados, descartados no gerador, fila, atraso de chegada/envio, falha e pendência ao encerrar o prazo de drenagem. Slots não atendidos não são sucesso nem desaparecem do denominador da taxa ofertada. Um driver de benchmark deve registrar os IDs enviados, admitidos, persistidos e concluídos independentemente, não inferir aceitação pelo retorno local do gerador. A preparação não prova capacidade real da taxa nem o protocolo persistente: a S3-07 mede uma conexão nova por troca; sem testemunho TLS e bytes por troca na conexão persistente, tal série é inválida. A verificação das fontes e políticas não transforma falhas em amostras válidas; discrepâncias permanecem nos dados brutos. Ver [ADR 0003](docs/adr/0003-preparacao-piloto.md).

Para comparar REST e SOAP, disponibilizar adapters de benchmark com a mesma operação lógica, payload e resposta; comparar apenas o custodiante com o administrador confundiria protocolo e função financeira. O ciclo completo permanece um cenário adicional. Reportar separadamente latência de aceitação, consulta, atualização do administrador e conclusão do ciclo, sem embutir espera financeira simulada na latência de aceitação.

Não declarar ausência de perdas apenas pela falta de erros: após interromper a carga, drenar ou identificar todas as instruções e comparar IDs enviados, persistidos e concluídos. Pendências bloqueadas contam como não resolvidas, impedindo declarar sucesso do cenário. Os resultados são de laboratório, sem certificação de conformidade regulatória ou segurança de produção.

## 8. Verificação e critérios de entrega

| ID | Teste obrigatório | Resultado esperado |
|---|---|---|
| T01 | Boleta válida e valores financeiros inconsistentes. | Fluxo completo no primeiro caso; rejeição explícita no segundo. |
| T02 | Duas criações simultâneas com a mesma identidade; repetição com conteúdo alterado. | Uma operação; conflito para conteúdo diferente. |
| T03 | Timeout após commit no custodiante e reinício do worker. | Recuperação por consulta; nenhum lançamento duplicado. |
| T04 | Indisponibilidade do administrador. | Liquidação preservada; atualização persistida e retomável; conciliação `NOT_READY`. |
| T05 | Mensagem adulterada, expirada, de outro destinatário/ambiente ou assinada por chave não autorizada. | Rejeição sem efeito financeiro em todos os perfis elegíveis de cada protocolo. |
| T06 | Remover ou invalidar uma assinatura no perfil duplo; trocar algoritmo ou `keyId`. | Rejeição integral. |
| T07 | JSON duplicado; XML com entidades, Body duplicado ou conteúdo assinado substituído. | Rejeição antes de processar negócio; nenhuma resolução externa. |
| T08 | Certificado inválido, identidade incompatível ou grupo TLS sem interseção. | Falha explícita, sem fallback. |
| T09 | Envelope repetido, reemissão válida e mesmo `messageId` com bytes diferentes. | Sem novo efeito; reemissão recupera resultado; conflito de ID é rejeitado. |
| T10 | Transições elegíveis da metodologia, inclusive v1→v2 e rotação com operações em trânsito. | Convergência mensurada; zero perdas e duplicidades; política anterior recusada após a janela. |
| T11 | Nova requisição em conexão antiga após ativação; chave revogada durante janela. | Rejeição; nenhuma extensão implícita da política anterior. |
| T12 | Evento antigo/duplicado, sequência com lacuna e divergência financeira inserida. | Sem regressão de estado; consulta resolve lacuna; divergência identificada por campo. |
| T13 | Reinício após outbox e após aplicação de efeito, antes da confirmação. | Estado recuperável e efeito aplicado uma única vez. |
| T14 | Vetores v1/v2; seis configurações em JWS e duas clássicas em WS-Security. | Provas cruzadas independentes por binding, mecanismo efetivo igual ao exigido e lacunas registradas, sem fallback. |

A [verificação integrada da Sprint 1](docs/sprint-1/evidence/registro.md#reprodução-e-evidência) cobre contratos, vetores e provas isoladas. Os vetores cobrem a parte de canonicalização e assinatura de T14, mas não demonstram C1–C6 nos dois adaptadores. A verificação da sprint não substitui a execução integral de T01–T14 para o aceite do MVP.

A [evidência S2-15](docs/sprint-2/evidence/s2-15.json) registra a repetição independente em checkout limpo do commit `db10dec4a395de2b9d82cc1b3c1ae8db8dcd5730`: o verificador integrado terminou com saída 0, sete suítes aprovadas e zero skips. Essa execução cobre somente o recorte C1 da matriz, não o aceite integral T01–T14 do MVP. Não houve CI configurada ou executada em runner fixado; a reprodução foi local em laboratório.

A [revisão preparatória da Sprint 3](docs/sprint-3/evidence/registro.md#revisão-preparatória--referência-de-migração) verifica formatos e perfis sob X25519, em recorte distinto da rodada integrada. O [encerramento da Sprint 3](docs/sprint-3/README.md) reúne o resultado funcional, o roteiro de reprodução e as evidências: células elegíveis, regressão C1, contraprova e bloqueios SOAP PQ. A rodada não é benchmark nem aceite integral do MVP.

Separar testes unitários de domínio, contratos, integração com banco e TLS reais, cenários de segurança e demonstrações ponta a ponta. A suíte de CI do MVP deve executar o fluxo C1 e verificações criptográficas disponíveis no ambiente fixado; a liberação exige os casos e células elegíveis, sem considerar testes pulados como aprovados. Benchmarks completos são executados fora da CI compartilhada.

## 9. Organização e sequência de implementação

```text
contracts/           # OpenAPI, WSDL/XSD e vetores de mensagens
src/domain/          # boleta, estados, validação e conciliação
src/application/     # casos de uso, outbox, recuperação e políticas
src/adapters/        # REST, SOAP, persistência e TLS
src/crypto/          # canonicalização, provedores e resolução de chaves
simulators/          # custodiante e administrador
tests/               # domínio, contratos, integração e segurança
fixtures/            # cadastros e cenários sintéticos
scripts/             # setup, demonstração e controle administrativo
deploy/              # contêineres e configuração local
bench/               # manifestos, configurações, coleta e análise
docs/adr/            # decisões técnicas e evidências de viabilidade
```

| Etapa | Entrega verificável |
|---|---|
| 1 — Viabilidade e contratos | Entregue na Sprint 1: referência de laboratório na ADR 0001, provas isoladas de assinatura e TLS, contratos congelados, vetores canônicos e assinados e fixtures. |
| 2 — Fluxo C1 | Entregue em laboratório no perfil C1 na Sprint 2, após o gate de stack dos serviços (§2): banco, outbox/inbox, API, simuladores, mTLS, ECDSA e cenário integrado com recuperação e conciliação ([S2-15](docs/sprint-2/evidence/s2-15.json)). |
| 3 — Configurações elegíveis | Verificadas em laboratório na [Sprint 3](docs/sprint-3/README.md) com bindings v2, TLS tradicional e híbrido, políticas estáticas e instrumentação por camada. SOAP PQ permanece bloqueado; segmentos TCP indisponíveis sob emulação. |
| 4 — Continuidade | Verificada em laboratório na [Sprint 4](docs/sprint-4/README.md): ativação de políticas versionadas, rotação de chaves e troca de binding, assinatura e grupo TLS com operações em trânsito, recuperação na ativação, controles negativos e piloto de medição. Imagens `amd64` emuladas; SOAP PQ segue bloqueado. |
| 5 — Avaliação | Pendente: coleta reduzida da [ADR 0004](docs/adr/0004-recorte-coleta-final.md), análise, instruções reproduzíveis e demonstração final. |

A entrega deve oferecer comandos documentados para preparar certificados/chaves e cadastros, iniciar o ambiente, executar testes, demonstrar sucesso e falhas, migrar políticas e coletar/analisar experimentos. Uma instalação limpa deve reproduzir o roteiro sem edição manual do banco. Nomes concretos dos comandos serão definidos com a stack; não apresentar comandos inexistentes como funcionais.

O MVP está concluído quando os contratos estão versionados, T01–T14 passam no escopo elegível, as configurações aplicáveis foram observadas, a migração suporta as transições declaradas sem violar invariantes e o relatório inclui bloqueios, dados brutos e manifesto. O README deve então ser atualizado com instalação, comandos reais e limitações encontradas.
