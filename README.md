# Crypto-Agile Financial Integrations

Plataforma de integração entre gestoras, administradores fiduciários e custodiantes, via APIs REST e Web Services SOAP, com foco em criptoagilidade e migração para criptografia pós-quântica.

> Projeto acadêmico desenvolvido para a eletiva Tópicos Avançados de Criptografia.

**Entrega parcial.** No ensaio curto em Docker Desktop/WSL2, a troca de formato com operações em trânsito preservou o efeito financeiro das 13 ordens. A campanha oficial e o aceite integral do MVP continuam pendentes. Consulte os [resultados e limites](#resultados-e-limites), os [comandos de reprodução](#como-reproduzir), os [critérios T01–T14](#critérios-de-aceite) e o [acesso às evidências](#acesso-às-evidências).

## Entregas por sprint

**Sprint 1 — contratos e provas isoladas.** Definimos a boleta, os contratos REST e SOAP e as mensagens assinadas, com vetores de teste. Confirmamos, fora dos serviços, que a stack assina com ECDSA e ML-DSA e negocia TLS 1.3 com X25519 e com o grupo híbrido. A partir daí, um erro de formato ou de primitiva não se confunde mais com um erro de integração. [Detalhes](https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/docs/sprint-1/README.md).

**Sprint 2 — fluxo financeiro clássico.** A boleta passou a percorrer gestora, plataforma, custodiante e administrador com mTLS e ECDSA, até a liquidação e a conciliação. O sistema resiste a reinício, resposta perdida e reenvio, e só reenvia depois de uma prova assinada de que o destinatário não recebeu a instrução. Essa base permite testar a migração sem confundir falha de integração com falha criptográfica. [Detalhes](https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/docs/sprint-2/README.md).

**Sprint 3 — perfis pós-quânticos em formatos padronizados.** Trocamos o envelope próprio por JWS no REST e XML Signature com WS-Security no SOAP ([ADR 0002](docs/adr/0002-formatos-migracao.md)). O fluxo rodou nas seis configurações do REST, com ML-DSA-65, perfil duplo e TLS híbrido, e nas duas possíveis do SOAP. O SOAP pós-quântico ficou registrado como lacuna de compatibilidade, porque o identificador de ML-DSA para XML Signature ainda não é aceito pelas bibliotecas. A tabela de bytes por configuração é o primeiro resultado da pergunta de pesquisa. [Detalhes](https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/docs/sprint-3/README.md).

**Sprint 4 — migração com operações em andamento.** As políticas passaram a ser versionadas e ativadas num instante combinado entre os participantes. Nove transições rodaram com carga constante e operações em trânsito, sem perda nem duplicidade: troca de formato, troca de assinatura, troca do grupo TLS, as duas juntas e rotação de chaves. Agora dá para medir o custo da migração, e não só o de cada configuração parada. O plano de coleta da Sprint 5 foi reduzido ao essencial ([ADR 0004](docs/adr/0004-recorte-coleta-final.md)), e a separabilidade do perfil duplo foi analisada na [ADR 0005](docs/adr/0005-separabilidade-perfil-duplo.md). [Detalhes](https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/docs/sprint-4/README.md).

**Sprint 5 — entrega parcial de contingência.** Em WSL2, o ensaio curto da revisão `409d36f` teve aceite independente: 13 ordens conciliadas na continuidade e uma comparação C1 v1→v2 em cada um dos três enlaces. A análise foi reproduzida a partir dos dois selos. Isso não constitui coleta oficial, qualificação para medir tempos nativos ou aceite integral do MVP. [Resultados, pendências e roteiro de demonstração](docs/CONTINGENCIA-SPRINT-5.md).

## Visão geral

As integrações entre instituições financeiras sustentam o envio de operações, a consulta de posições e movimentações e o acompanhamento da liquidação de ativos. A substituição de mecanismos de autenticação, certificados, chaves e algoritmos em uma migração pós-quântica pode comprometer a interoperabilidade e a continuidade desses processos.

O projeto propõe uma camada de integração com componentes criptográficos substituíveis e políticas específicas por participante, para experimentar a transição entre perfis tradicional, pós-quântico e combinado.

**Questão de pesquisa:** qual o custo operacional e de compatibilidade de migrar, de forma gradual e sem interromper o processamento, integrações heterogêneas (REST/JSON e SOAP/XML) para criptografia pós-quântica?

## Resultados e limites

| Fonte | O que foi observado | Limite |
|---|---|---|
| Sprint 3, políticas estáticas | REST C1–C6 e SOAP C1/C4 funcionaram no laboratório. No REST, ML-DSA-65 acrescentou cerca de 4,3 kB de corpo HTTP por mensagem frente a ES256. | SOAP C2/C3/C5/C6 são bloqueios de compatibilidade na stack dos serviços. O enlace SOAP continua clássico mesmo quando os enlaces REST usam ML-DSA. |
| Sprint 4, migração sob carga sintética | Nove transições, 117 ordens conciliadas por rodada aprovada, um débito e um crédito por ordem. | Os relatórios originais de convergência e os totais de atrito não foram recuperados. Não são zeros nem repetições da campanha final. |
| Ensaio curto S5, revisão medida `409d36f57f621742d8ad05c0f827336259cc7b72` | Na transição de formato v1→v2, 13/13 ordens em `MATCHED`, duas em trânsito na ativação. A contraprova sem testemunho do grupo TLS falhou como esperado. | Um ensaio em WSL2. Não houve campanha oficial (0/45 execuções da matriz), tempos nativos, CI de aceite nem comparação estatística de desempenho. |

**Custo da mudança de formato no ensaio curto.** Diferenças v2 − v1 em bytes, com a mesma boleta, ação, ECDSA e X25519 em cada enlace:

| Enlace | Corpo HTTP (pedido / resposta) | TLS (escrito / lido pelo cliente, sem handshake) |
|---|---:|---:|
| Gestora → plataforma REST | +352 / +412 | +357 / +417 |
| Plataforma → custodiante REST | +381 / +249 | +386 / +255 |
| Plataforma → administrador SOAP | +740 / +729 | +743 / +729 |

O formato mudou as rotas, mídias e envelopes, sem mudar a boleta. Os bytes não medem latência e as três linhas representam operações diferentes.

**[Apresentação final (PDF)](docs/apresentacao/crypto-agile-financial-integrations.pdf)** · [Editar, apresentar e exportar os slides](docs/apresentacao/README.md). São 9 minutos, 10 slides principais e cinco apêndices técnicos. A apresentação distingue os resultados históricos das Sprints 3 e 4 do ensaio curto da Sprint 5 e explicita que a campanha oficial, a comparação estatística de desempenho em ambiente nativo e o aceite integral do MVP continuam pendentes.

## Acesso às evidências

- **[Baixar evidências sanitizadas do ensaio curto (ZIP)](bench/evidence/s5-ensaio-curto.zip)** — relatório, cobertura T01–T14, resumos dos dois manifestos e dados por enlace. Abra `relatorio.md` para a interpretação ou subtraia v1 de v2 em `dados-sanitizados.json` para conferir a tabela de bytes. SHA-256 do ZIP: `7812acc0cacdba6fef8835362b9a88386d075e6d833258323068ced4dc36ce15`.
- **Arquivo histórico publicado:** a [árvore `837d82396ef04fc0b042c979d8d129271ec25ee2`](https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/tree/837d82396ef04fc0b042c979d8d129271ec25ee2) preserva os planos, evidências e apresentações intermediárias, a SPEC, as instruções de trabalho e os guias desta base. Para consultá-la offline após obter a revisão: `git show 837d82396ef04fc0b042c979d8d129271ec25ee2:SPEC.md`. Essa revisão antecede o ensaio curto.
- **Entrega na estação autorizada:** `%LOCALAPPDATA%\CAFI\S5-entrega-parcial\sintese` contém os quatro arquivos também distribuídos no ZIP. A matriz distingue cobertura histórica, evidência do ensaio e critérios pendentes.
- **Reprodução offline:** ao lado de `sintese`, `historico.bundle` preserva o código medido e a revisão de arquivo. `reproducao-privada` contém rascunho, manifestos, trilhas e a análise selada; `SHA256SUMS` permite conferir os arquivos. Nesta estação, a leitura das duas tentativas e a análise em clone limpo do bundle reproduziram o SHA-256 `f388db3e19f2eda311538295de2631c9273fd5aa4270645dcb5dd5b3cd062d39`. O acervo privado fica fora do Git. A conferência local não é aceite independente do MVP.

## Como reproduzir

Na raiz de um checkout limpo, use Git, Python 3.10+, Docker Linux `amd64` e Compose ≥ 2.24.4. Use PowerShell para o verificador S1. As suítes de integração compartilham tags de imagens: execute uma por vez. Os comandos abaixo são para reprodução funcional em laboratório, separada do ensaio arquivado.

```sh
docker build --platform linux/amd64 -f deploy/spikes/Dockerfile -t cafi-spikes:s1 .
docker build --platform linux/amd64 -f deploy/contracts/Dockerfile --target soap -t cafi-soap:s1 .
docker build --platform linux/amd64 -t cafi-transport:s2-03 spikes/s2-03
powershell -NoProfile -File scripts/verify-sprint1/verify.ps1
```

No Linux/WSL, escolha um diretório novo e privado fora do checkout para os relatórios. A demo C1 provisiona cadastros, chaves, bancos e serviços temporários, aguarda prontidão e limpa seu projeto Compose ao terminar:

```sh
OUT=$(mktemp -d)
python3 -B scripts/verify-sprint2/verify.py --demo-only
python3 -B scripts/verify-sprint2/verify.py
curl -fsSL https://www.rfc-editor.org/rfc/rfc9964.txt -o "$OUT/rfc9964.txt"
python3 -B scripts/verify-sprint3/verify.py --rfc9964 "$OUT/rfc9964.txt" --report "$OUT/perfis.json"
python3 -B scripts/verify-sprint3/verify.py --counterproof --report "$OUT/negativo.json"
python3 -B scripts/verify-sprint4/matrix.py --seed 408 --output "$OUT/matriz"
python3 -B scripts/verify-sprint4/matrix.py --counterproof "$OUT/matriz/binding-trace.json" --output "$OUT/contraprova"
```

A demo deve chegar a `SETTLED`/`MATCHED`; a regressão C1 exige sete suítes. Nas matrizes, o sucesso nominal exige saída 0, sem skips obrigatórios. **Cada contraprova deve sair 1 pela falta intencional do testemunho TLS**. Timeout, falha de prontidão ou mecanismo diferente invalidam a rodada; consulte o relatório correspondente. A matriz S4 prepara e ativa as políticas com carga; não substitui a série oficial.

**Reanalisar o ensaio existente, sem coletar:** em PowerShell, a partir de uma pasta temporária onde `cafi-replay` ainda não exista, execute os comandos abaixo. Use a revisão medida: as entradas e os hashes da árvore documental mudaram com o arquivamento. Interrompa se qualquer comando retornar código diferente de zero.

```powershell
$P = Join-Path $env:LOCALAPPDATA CAFI
$Entrega = Join-Path $P S5-entrega-parcial
$A = Join-Path $Entrega reproducao-privada
git clone --no-checkout "$Entrega\historico.bundle" cafi-replay
Set-Location cafi-replay
git checkout --detach 409d36f57f621742d8ad05c0f827336259cc7b72
$M = Get-Content -Raw "$Entrega\sintese\manifestos.json" | ConvertFrom-Json
$D = $M[0].draftSHA256
$R1, $H1 = $M[0].runId, $M[0].terminalSHA256
$R2, $H2 = $M[1].runId, $M[1].terminalSHA256
$C = @('--private-root', $P, '--draft', "$A\draft.json", '--draft-sha256', $D, '--campaign', "$A\rehearsal")
py -B -m bench.final validate-final --private-root $P --draft "$A\draft.json" --draft-sha256 $D
py -B -m bench.final recover @C --run-id $R1 --terminal-sha256 $H1 | Out-Null
py -B -m bench.final recover @C --run-id $R2 --terminal-sha256 $H2 | Out-Null
$Out = Join-Path $P ("analise-{0}.json" -f [guid]::NewGuid())
py -B -m bench.final analyze @C --output $Out
Get-FileHash -Algorithm SHA256 $Out
```

O hash deve coincidir com o da análise original: `shortComplete: true` e `bytes.officialCellsCompleted: 0`. O [protocolo de preparação, coleta curta e recuperação](bench/COLETA-FINAL.md) descreve `prepare` e `collect` com seus pré-requisitos. O protocolo não está congelado; `collect --mode final` retorna 2.

## Critérios de aceite

**Invariantes.** Uma instrução imutável produz no máximo um efeito financeiro; recebimento, aceitação e liquidação são eventos distintos. Falha técnica não é rejeição financeira. Divergência entre os três registros não desfaz a liquidação. Após entrega incerta ao custodiante ou administrador, consultar com uma mensagem nova; só ausência assinada, válida e correlacionada autoriza um reenvio idempotente. Nenhuma incompatibilidade autoriza reduzir a proteção. Ver também o [modelo de ameaças](docs/security/threat-model.md) e as [decisões de arquitetura](docs/adr/).

| ID | Condição obrigatória na candidata |
|---|---|
| T01 | Boleta válida completa o fluxo; valores financeiros inconsistentes geram rejeição explícita. |
| T02 | Criações simultâneas da mesma identidade geram uma operação; alteração do conteúdo gera conflito. |
| T03 | Timeout após commit no custodiante e reinício do worker: recuperar por consulta, sem duplicar lançamento. |
| T04 | Administrador indisponível: liquidação preservada, atualização retomável, conciliação `NOT_READY`. |
| T05 | Recusar adulteração, expiração, destinatário ou ambiente errado e chave não autorizada, sem efeito em qualquer perfil elegível. |
| T06 | Em DUAL, recusar o conjunto se faltar ou falhar uma assinatura ou houver troca de algoritmo ou `keyId`. |
| T07 | Recusar JSON com duplicatas e XML com entidades, Body duplicado ou conteúdo assinado substituído antes do negócio, sem resolução externa. |
| T08 | Certificado inválido, identidade incompatível ou grupos TLS disjuntos: falhar explicitamente, sem fallback. |
| T09 | Replay e reemissão válida não reaplicam efeito; o mesmo `messageId` com bytes diferentes gera conflito. |
| T10 | Medir convergência nas transições elegíveis, inclusive v1→v2 e rotação em trânsito; zero perdas ou duplicidades e recusa da política antiga após a janela. |
| T11 | Recusar nova requisição na conexão antiga após ativação e chave revogada mesmo dentro da janela. |
| T12 | Evento antigo ou duplicado não regride estado; consulta resolve lacuna; divergência é identificada por campo. |
| T13 | Reinício após outbox ou após efeito antes da confirmação: recuperar estado e aplicar efeito uma única vez. |
| T14 | Cruzar vetores v1/v2 com provas independentes e observar o mecanismo exigido nas seis células JWS e duas WS-Security, com lacunas explícitas e sem fallback. |

Esta tabela define resultados esperados. O aceite exige evidência por critério e enlace na candidata, CI de C1 e criptografia em ambiente fixado e acesso a relatório, manifestos e dados sanitizados. Resultados históricos, mocks e casos pulados não aprovam a candidata.

## Cenário

Segundo o Banco Central do Brasil, o Sistema Financeiro Nacional (SFN) compreende as entidades e instituições que promovem a intermediação financeira, aproximando os agentes que disponibilizam recursos daqueles que necessitam de financiamento.

O cenário inicial simula a troca de informações entre gestoras de recursos, administradores fiduciários e custodiantes para processar e acompanhar operações (Tabela 1).

<div align="center">
<sub>Tabela 1: Agentes de Mercado</sub>

| Participante | Atuação no SFN (síntese com base em materiais da CVM) | Responsabilidade no cenário |
|---|---|---|
| Gestora de recursos | Gestão da carteira de valores mobiliários, incluindo decisões de alocação e negociação, conforme mandato, política de investimento e limites regulatórios. | Enviar instruções de operações via API e acompanhar aceitação, rejeição e processamento. |
| Administrador fiduciário | Administração fiduciária do fundo: manutenção de registros e documentos, prestação de informações e contratação e acompanhamento de serviços. | Receber informações das operações e manter registros e controles do fundo. |
| Custodiante | Custódia de valores mobiliários: conservação e controle dos ativos, conciliação com o depositário central, processamento de instruções de movimentação e tratamento de eventos. | Receber instruções, simular a liquidação e informar posições e movimentações. |

<sup>Fonte: material elaborado pelos autores (2026).</sup>
</div>

As responsabilidades no cenário não abrangem todas as atribuições regulatórias dos participantes.

## Fluxo inicial

O fluxo previsto integra gestora, custodiante e administrador a partir do registro da boleta, após a negociação de renda fixa com a contraparte fora da plataforma. O exemplo considera a compra fictícia de uma debênture no mercado secundário (Tabela 2).

<div align="center">
<sub>Tabela 2: Boleta da Operação</sub>

| Campo | Valor de exemplo |
|---|---|
| Identificador da operação | OP-000001 |
| Carteira | Fundo Alfa |
| Tipo de operação | Compra definitiva |
| Tipo de ativo | Debênture |
| Identificador do ativo | DEB-FICTICIA-01 |
| Emissor do ativo | Companhia Exemplo |
| Contraparte | Instituição Beta |
| Data de negociação | D |
| Data de liquidação acordada | D+1 útil |
| Indexador | IPCA |
| Taxa de emissão | IPCA + 6,00% a.a. |
| Taxa negociada | IPCA + 6,50% a.a. |
| Quantidade | 100 |
| PU de negociação | R$ 980,500000 |
| Valor financeiro bruto | R$ 98.050,00 |
| Moeda | BRL |
| Custodiante | Custodiante Gama |
| Administrador fiduciário | Administrador Delta |

<sup>Fonte: material elaborado pelos autores (2026).</sup>
</div>

O processamento segue as etapas abaixo:

1. **Registro da boleta:** a gestora informa os dados da operação. A plataforma atribui um identificador único e registra a versão da instrução.

2. **Validação local:** a plataforma verifica campos obrigatórios, permissões, cadastros, datas, duplicidade e consistência entre quantidade, PU e financeiro. A validação entre taxa e PU requer um motor de cálculo compatível com o título, fora do escopo inicial.

3. **Preparação e proteção:** o conector adapta a instrução ao contrato REST/JSON ou SOAP/XML do destinatário e aplica o perfil criptográfico da integração. A assinatura protege os dados financeiros e o [contexto da mensagem](contracts/messages/).

4. **Recebimento e aceitação:** o custodiante simulado verifica a proteção criptográfica, a autorização, a validade e as regras operacionais. Reenvio idêntico não gera nova operação; conteúdo diferente para o mesmo identificador gera conflito.

5. **Liquidação simulada:** a plataforma consulta o status da operação. Na compra, a simulação considera a saída de recursos e a entrada dos títulos na carteira. Impedimentos geram pendência ou falha com motivo informado.

6. **Atualização e conciliação:** o administrador recebe os dados para os registros e controles do fundo. A plataforma sinaliza divergências de carteira, ativo, quantidade, taxa negociada, PU, financeiro ou data de liquidação.

```mermaid
flowchart TD
    A["Gestora registra a boleta"] --> B["Plataforma valida dados e permissões"]
    B --> C{"Instrução válida?"}
    C -->|Não| D["Devolver inconsistências à gestora"]
    C -->|Sim| E["Conector prepara e protege a mensagem"]
    E --> F["Custodiante verifica a instrução"]
    F --> G{"Instrução aceita?"}
    G -->|Não| H["Retornar rejeição e motivo"]
    G -->|Sim| I["Acompanhar processamento e liquidação simulada"]
    I --> J["Atualizar gestora e administrador"]
```

A conciliação compara os registros dos participantes:

```mermaid
flowchart TD
    A["Boleta da gestora"] --> D["Comparar dados da operação"]
    B["Retorno do custodiante"] --> D
    C["Registro do administrador"] --> D
    D --> E{"Dados consistentes?"}
    E -->|Sim| F["Marcar como conciliada"]
    E -->|Não| G["Registrar divergência para análise"]
```

Os estados da operação são apresentados na Tabela 3.

<div align="center">
<sub>Tabela 3: Status das Operações</sub>

| Estado | Significado |
|---|---|
| Registrada | A boleta foi salva na plataforma. |
| Validada | A instrução passou pelas verificações locais. |
| Enviada | A instrução foi transmitida ao destinatário. |
| Recebida | O destinatário confirmou o recebimento. |
| Aceita | A instrução foi aprovada para processamento. |
| Rejeitada | A instrução não foi aceita, com motivo informado. |
| Pendente de liquidação | A operação aguarda as condições da liquidação simulada. |
| Liquidada | A simulação confirmou a movimentação financeira e dos ativos. |
| Falha na liquidação | A simulação identificou impedimento à conclusão. |

<sup>Fonte: material elaborado pelos autores (2026).</sup>
</div>

**Recebimento, aceitação e liquidação são eventos distintos.** Sem confirmação conclusiva, a plataforma consulta o estado antes de repetir o envio.

O resultado da conciliação é acompanhado separadamente: uma operação liquidada pode apresentar divergências entre os registros.

## Criptoagilidade

No MVP, os mecanismos de estabelecimento de chaves e de assinatura de mensagens serão configurados por integração e desacoplados da lógica de negócio.

| Camada | Aplicação no projeto | Mecanismos previstos |
|---|---|---|
| Estabelecimento de chaves | Estabelecer os segredos que protegem o canal de comunicação. | X25519 e grupo híbrido X25519MLKEM768, em TLS 1.3. |
| Proteção do transporte | Cifrar e verificar a integridade dos dados transmitidos, com chaves derivadas pelo TLS. | Criptografia autenticada, como AES-GCM. |
| Assinatura das mensagens | Verificar a autenticidade e a integridade de boletas e confirmações, independentemente da conexão. | REST/JWS: ES256, ML-DSA-65 e perfil duplo com ambas as assinaturas obrigatórias. SOAP/WS-Security: ECDSA P-256; PQ bloqueado. |

O estabelecimento híbrido combina mecanismos tradicionais e pós-quânticos, sem tornar pós-quântica a autenticação do canal. Os certificados e algoritmos de assinatura do TLS serão identificados separadamente e permanecerão tradicionais; a autenticação pós-quântica ficará na camada de mensagem.

A política de cada integração definirá grupos de estabelecimento de chaves, perfis de assinatura e chaves autorizadas. A implementação usará protocolos e bibliotecas consolidados, sem desenvolver algoritmos ou combinações criptográficas próprias.

Na migração, mudanças no grupo de estabelecimento de chaves exigirão novas conexões. Incompatibilidades deverão gerar falhas explícitas, sem redução automática da proteção exigida (*downgrade*).

## Escopo do MVP

O MVP deve demonstrar uma compra de debênture de ponta a ponta, com três participantes simulados, persistência do estado e troca de política criptográfica durante o processamento. A gestora enviará a boleta pela API da plataforma; os conectores do custodiante REST/JSON e do administrador SOAP/XML traduzirão os contratos externos para um modelo interno comum.

| Entrega | Implementação mínima | Critério de aceite |
|---|---|---|
| Registro e controle da operação | Boleta da Tabela 2, validações locais, autorização e histórico de estados persistido. | Dados inválidos são rejeitados com motivo; uma boleta válida recebe identificador e pode ser consultada. |
| Integração com os participantes | Envio ao custodiante, consulta de status e atualização do administrador, com contratos OpenAPI e WSDL/XSD. | A operação percorre aceitação, liquidação simulada e registro no administrador, com rastreabilidade pelo identificador. |
| Reenvio e conciliação | Idempotência por emissor, identificador e versão; comparação dos campos financeiros entre os registros. | Reenvio idêntico não duplica o processamento; conteúdo diferente para a mesma chave gera conflito; divergência inserida no teste é identificada. |
| Proteção das mensagens | Conteúdo assinado e canonicalização definidos por contrato; provedores ECDSA P-256 e ML-DSA-65; perfil duplo exigindo ambas as assinaturas. | Instruções e confirmações válidas são verificadas; adulteração, expiração, destinatário incorreto e chave não autorizada são rejeitados. |
| Política e migração | Configuração por integração, TLS 1.3 tradicional ou híbrido, rotação de chaves e regra explícita para mensagens e conexões em andamento. | A política muda sem alterar a lógica financeira; novas conexões usam o grupo exigido; mensagens em trânsito seguem a política de transição; mecanismos desabilitados não são aceitos fora dela. |
| Evidências de execução | Logs com operação, versão da política, identificador de chave, mecanismos utilizados e resultado; scripts de demonstração e medição. | O fluxo, as falhas previstas e a migração são reproduzíveis, sem registrar chaves privadas nos logs. |

**Conclusão do MVP:** executar o fluxo financeiro, demonstrar os três perfis JWS e a referência WS-Security clássica, cruzar as células elegíveis com os dois grupos TLS, documentar a lacuna SOAP PQ e medir a migração sem perda ou duplicidade nas transições suportadas. Fluxo misto não equivale a autenticação PQ nos três enlaces.

**Fora do escopo:** instituições e infraestrutura reais de mercado, movimentação financeira real, cálculo de PU a partir da taxa, negociação com contrapartes, autenticação pós-quântica do TLS, HSM e interface gráfica. A execução utiliza dados sintéticos, APIs e scripts; notificações assíncronas ficam para uma evolução posterior.

## Plano de desenvolvimento

Planejamento original em cinco semanas. Os resultados observados e as lacunas da entrega estão em [Resultados e limites](#resultados-e-limites).

| Semana | Trabalho e entrega | Critério de conclusão |
|---|---|---|
| [1 — Contratos e viabilidade](https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/docs/SPRINT-1.md) | Definir modelo da boleta, transições de estado, contratos REST/SOAP, conteúdo assinado e ameaças consideradas. Executar uma prova mínima de assinatura/verificação ECDSA e ML-DSA e de negociação TLS com os dois grupos previstos. | Contratos e vetores de mensagem disponíveis; algoritmos executados e grupo TLS negociado confirmado no ambiente escolhido. Limitações de suporte registradas antes de implementar os conectores. |
| [2 — Fluxo tradicional completo](https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/docs/SPRINT-2.md) | Implementar API da gestora, persistência, custodiante REST, administrador SOAP e consulta de status. Integrar ECDSA e TLS tradicional, autorização, idempotência e conciliação. | Um script registra, envia, acompanha e concilia a operação em C1; testes cobrem rejeição, reenvio, conflito e divergência. |
| [3 — Perfis substituíveis](https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/docs/SPRINT-3.md) | Exercitar JWS, WS-Security clássico, TLS híbrido e políticas por integração. Instrumentar tempos, tamanhos, recursos e mecanismos efetivamente utilizados. | Células elegíveis verificadas, SOAP PQ classificado como bloqueado e mensagens inválidas recusadas, inclusive quando falta uma assinatura no perfil duplo. |
| [4 — Migração e piloto](https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/docs/SPRINT-4.md) | Implementar rotação de chaves, ativação de políticas e transição de conexões e mensagens. Testar incompatibilidade e tentativa de downgrade. Executar o piloto e fixar os parâmetros da coleta. | Migração e rotação ocorrem sob carga com rastreabilidade, sem perda ou duplicidade; falhas são explícitas; protocolo final e scripts estão prontos para repetição. |
| [5 — Experimentos e entrega](https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/docs/SPRINT-5.md) | Executar a coleta reduzida da [ADR 0004](docs/adr/0004-recorte-coleta-final.md), com a migração em primeiro lugar, num host nativo. Gerar análise comparativa, tabela de custo de compatibilidade, limitações, instruções de execução e roteiro de demonstração. | Dados brutos, configurações e relatório permitem reproduzir e interpretar os resultados; demonstração atende aos critérios do MVP. |

## Metodologia de avaliação

A ISO/IEC 25010 orienta os requisitos de qualidade, com ênfase em segurança, compatibilidade e eficiência de desempenho. A avaliação comparará custo computacional, tráfego e continuidade do processamento. Os testes funcionais e de segurança precederão a coleta de desempenho.

### Configurações e medidas

**Comparação de formato:** em cada enlace, comparar envelope v1 e binding v2 com a mesma boleta e ação, ECDSA P-256/SHA-256, mesma política de segurança e mTLS 1.3/X25519. Manter runtime, infraestrutura e carga; diferenças incluem serialização e região assinada. Não combinar amostras de versões diferentes numa comparação de algoritmo.

**Comparação de assinatura e de transporte:** o REST/JWS tem desenho 2 × 3. Para comparar assinaturas, fixar binding, enlace, TLS e carga e mudar só o regime de assinatura e suas chaves. Para comparar TLS, fixar binding e regime de assinatura. **C1 v2 é a referência** de cada série; C1 v1 é a referência histórica. A autenticação TLS permanece tradicional em todas as configurações.

| Configuração | Estabelecimento de chaves | Assinatura da mensagem |
|---|---|---|
| C1 (referência) | X25519 | ECDSA P-256 |
| C2 | X25519 | ML-DSA-65 |
| C3 | X25519 | ECDSA P-256 + ML-DSA-65 |
| C4 | X25519MLKEM768 | ECDSA P-256 |
| C5 | X25519MLKEM768 | ML-DSA-65 |
| C6 | X25519MLKEM768 | ECDSA P-256 + ML-DSA-65 |

SOAP/WS-Security admite C1 e C4. C2, C3, C5 e C6 SOAP são **bloqueios de compatibilidade**, não amostras iguais a zero ou falhas descartadas. Não imputar medidas nem preencher com o envelope próprio. Um ensaio com REST PQ e SOAP clássico deve ser rotulado **por enlace**, não como migração PQ integral. COSE não entra nesta série: medir serialização binária e seus efeitos em bytes exigiria uma hipótese separada.

| Medição | Métricas e limites da medida |
|---|---|
| Primitivas | Tempo de geração de chaves, assinatura e verificação (µs), sem serialização; tamanho de chave pública e assinatura (bytes). |
| Conexão TLS | Tempo do início da conexão à conclusão do handshake (ms), bytes e pacotes trocados, sem retomada de sessão. |
| Fluxo REST/JSON e SOAP/XML | Latência do envio até aceitação ou rejeição e da consulta de status (ms); canonicalização e serialização separadas (µs); tamanho do envelope (bytes), vazão (ops/s), CPU e memória por processo. A espera pela liquidação simulada não compõe a latência de aceitação. |
| Migração e rotação | Taxa de erro, perdas, duplicidades, trocas interrompidas ou recuperadas por consulta e tempo de convergência: da ativação da política até todas as novas mensagens e conexões usarem a configuração-alvo. |

**Custo de compatibilidade.** Tempo e bytes medem o custo operacional. O custo de compatibilidade é medido à parte, em quatro componentes ([ADR 0004](docs/adr/0004-recorte-coleta-final.md)):

- **Mudança de contrato:** o que o participante precisa alterar para usar a configuração nova (rota, tipo de mídia, ação SOAP, estrutura do envelope, chaves) e se isso quebra um par que ainda não migrou.
- **Interoperabilidade:** se bibliotecas independentes (JWCrypto para JWS, SignXML para XML Signature) geram e verificam as nossas mensagens em cada perfil.
- **Bloqueios:** configurações que não podem ser executadas por falta de suporte, com a causa. Hoje são as quatro células SOAP pós-quânticas.
- **Atrito na transição:** trocas recusadas, interrompidas ou recuperadas por causa da ativação, contadas pelo verificador da matriz de migração em cada célula.

As configurações elegíveis serão comparadas sob o mesmo binding e carga. Para separar o efeito do transporte do papel do participante, os testes REST versus SOAP usarão instruções equivalentes; não comparar o papel do custodiante com o do administrador como se fossem a mesma operação. O fluxo integrado valida continuidade. Registrar bibliotecas produtoras/verificadoras, mudanças exigidas, tamanho de mensagem e combinações aceitas/recusadas. Falhas, rejeições indevidas e timeouts serão contados à parte das rejeições esperadas nos testes negativos.

### Execução e controles

1. **Preparar o ambiente:** registrar hardware, sistema operacional, versões fixadas das bibliotecas, afinidade e política de frequência da CPU. Usar máquina dedicada ou VM com recursos fixos e sem carga concorrente. Gerar boletas com semente e tamanho fixos por cenário; medir tempos com relógio monotônico e minimizar a interferência da instrumentação.
2. **Validar em piloto:** conferir tamanhos de chaves e assinaturas com as especificações, estabilidade das medidas e rejeição de mensagens adulteradas, expiradas ou com contexto incorreto. Confirmar o grupo TLS negociado e os algoritmos utilizados; invalidar execuções com mecanismos diferentes dos configurados. Ajustar e registrar aquecimento, amostragem e duração antes da coleta definitiva.
3. **Coletar com repetição:** a coleta final segue a ordem da [ADR 0004](docs/adr/0004-recorte-coleta-final.md). Primeiro, cinco repetições da matriz de migração. Depois, bytes e custo de compatibilidade por célula. Por fim, tempos da operação equivalente REST/SOAP, das primitivas e do handshake, com 10 execuções independentes por cenário, reinício de processos e ordem aleatória com semente registrada. Por execução: 1.000 ciclos após 100 de aquecimento, 1.000 amostras de primitivas e 200 handshakes. O plano original de 30 execuções e amostras dez vezes maiores foi reduzido para caber no prazo.
4. **Controlar rede e carga:** medir em loopback, com um cliente e taxa de chegada fixa (*open-loop*), registrando filas, atrasos e requisições não atendidas para evitar omissão coordenada. Separar conexões novas de persistentes, sem retomada TLS; medir handshakes isolados apenas em conexões novas. Coletar num host Linux `amd64` nativo; tempos medidos sob emulação descrevem só aquele ambiente. A grade de RTT emulado (20 e 80 ms) com 8 e 32 clientes e a rampa de vazão máxima foram calibradas no piloto, mas ficam fora da série principal.
5. **Exercitar a transição:** manter carga constante, com operações em trânsito, na troca de binding v1→v2, nas migrações C1→C2 a C1→C6 e na rotação de chaves, como na [matriz da Sprint 4](https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/docs/sprint-4/README.md). Registrar janela, política aplicada e tempo de convergência. Conferir que instruções e registros finais correspondem sem perdas ou duplicidades; incompatibilidade e downgrade devem produzir falhas explícitas.

### Análise e reprodução

Reportar mediana, intervalo interquartil e p95 das latências; média e desvio-padrão de vazão e recursos entre execuções; e sobrecarga de tempo e bytes em relação a C1, sob condições equivalentes. A unidade independente de análise é a **execução**, não cada requisição. Calcular intervalos de confiança de 95% por bootstrap com 10.000 reamostragens entre execuções, inclusive para as razões em relação à referência. Manter os valores atípicos e discutir sua influência.

O desempenho é comparativo, sem limite absoluto de aprovação previamente definido. Separar o custo da primitiva, medido sem serialização, do custo do perfil (que inclui representação e, em DUAL, duas verificações). ES256 e ML-DSA-65 não são níveis de segurança equivalentes. Diferenças entre bibliotecas, variabilidade do ambiente, carga sintética e ausência de HSM limitam a generalização para produção.

Os scripts e o esquema de manifesto ficam em `bench/`. Para localizar as entradas do ensaio curto e reanalisá-las, consulte o [acesso às evidências](#acesso-às-evidências) e os [comandos de reprodução](#como-reproduzir). Não há tabelas estatísticas de uma campanha oficial nesta entrega.

## Dicionário de medidas

Registro histórico da instrumentação S3-07. Para obter o dicionário em formato estruturado: `python -m c1.metrics dictionary`.

### Registro por tentativa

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

### TLS e recursos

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

### Primitivas fora do fluxo

`python -m c1.metrics primitives --iterations N` gera chaves, assina e verifica uma mensagem fixa de 1024 B com ECDSA P-256 e ML-DSA-65 pelo binding EVP do laboratório, sem serialização nem arquivo de chave. A verificação é cronometrada sobre a chave pública já importada. Também relata SPKI, chave pública bruta e larguras de assinatura, para conferência com as especificações. É uma amostra funcional; aquecimento, número de iterações e ambiente controlado pertencem ao piloto.

### Validade de uma execução

O verificador [`scripts/verify-sprint3/measures.py`](scripts/verify-sprint3/measures.py) marca a execução **inválida** — e conserva a falha — se faltar ou divergir: nome fora do dicionário, valor negativo ou não inteiro, soma de segmentos acima do total, contadores TLS ausentes ou decrescentes, grupo/protocolo/suíte observados diferentes do exigido pela célula, política local diferente da prevista, algoritmos ou larguras de assinatura incompatíveis com o perfil, ou bytes que não coincidem entre o cliente e o servidor da mesma conexão.
