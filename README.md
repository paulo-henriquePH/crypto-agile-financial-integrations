# Crypto-Agile Financial Integrations

Plataforma de integração entre gestoras, administradores fiduciários e custodiantes, via APIs REST e Web Services SOAP, com foco em criptoagilidade e migração para criptografia pós-quântica.

> Projeto acadêmico desenvolvido para a eletiva Tópicos Avançados de Criptografia.

## Entregas por sprint

**Sprint 1 — contratos e provas isoladas.** Definimos a boleta, os contratos REST e SOAP e as mensagens assinadas, com vetores de teste. Confirmamos, fora dos serviços, que a stack assina com ECDSA e ML-DSA e negocia TLS 1.3 com X25519 e com o grupo híbrido. A partir daí, um erro de formato ou de primitiva não se confunde mais com um erro de integração. [Detalhes](docs/sprint-1/README.md).

**Sprint 2 — fluxo financeiro clássico.** A boleta passou a percorrer gestora, plataforma, custodiante e administrador com mTLS e ECDSA, até a liquidação e a conciliação. O sistema resiste a reinício, resposta perdida e reenvio, e só reenvia depois de uma prova assinada de que o destinatário não recebeu a instrução. Essa base permite testar a migração sem confundir falha de integração com falha criptográfica. [Detalhes](docs/sprint-2/README.md).

**Sprint 3 — perfis pós-quânticos em formatos padronizados.** Trocamos o envelope próprio por JWS no REST e XML Signature com WS-Security no SOAP ([ADR 0002](docs/adr/0002-formatos-migracao.md)). O fluxo rodou nas seis configurações do REST, com ML-DSA-65, perfil duplo e TLS híbrido, e nas duas possíveis do SOAP. O SOAP pós-quântico ficou registrado como lacuna de compatibilidade, porque o identificador de ML-DSA para XML Signature ainda não é aceito pelas bibliotecas. A tabela de bytes por configuração é o primeiro resultado da pergunta de pesquisa. [Detalhes](docs/sprint-3/README.md).

**Sprint 4 — migração com operações em andamento.** As políticas passaram a ser versionadas e ativadas num instante combinado entre os participantes. Nove transições rodaram com carga constante e operações em trânsito, sem perda nem duplicidade: troca de formato, troca de assinatura, troca do grupo TLS, as duas juntas e rotação de chaves. Agora dá para medir o custo da migração, e não só o de cada configuração parada. O plano de coleta da Sprint 5 foi reduzido ao essencial ([ADR 0004](docs/adr/0004-recorte-coleta-final.md)), e a separabilidade do perfil duplo foi analisada na [ADR 0005](docs/adr/0005-separabilidade-perfil-duplo.md). [Detalhes](docs/sprint-4/README.md).

**Sprint 5 — entrega parcial de contingência.** Em WSL2, o ensaio curto da revisão `409d36f` teve aceite independente: 13 ordens conciliadas na continuidade e uma comparação C1 v1→v2 em cada um dos três enlaces. A análise foi reproduzida a partir dos dois selos. Isso não constitui coleta oficial, qualificação para medir tempos nativos ou aceite integral do MVP. [Resultados, pendências e roteiro de demonstração](docs/CONTINGENCIA-SPRINT-5.md).

## Visão geral

As integrações entre instituições financeiras sustentam o envio de operações, a consulta de posições e movimentações e o acompanhamento da liquidação de ativos. A substituição de mecanismos de autenticação, certificados, chaves e algoritmos em uma migração pós-quântica pode comprometer a interoperabilidade e a continuidade desses processos.

O projeto propõe uma camada de integração com componentes criptográficos substituíveis e políticas específicas por participante, para experimentar a transição entre perfis tradicional, pós-quântico e combinado.

**Questão de pesquisa:** qual o custo operacional e de compatibilidade de migrar, de forma gradual e sem interromper o processamento, integrações heterogêneas (REST/JSON e SOAP/XML) para criptografia pós-quântica?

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

O plano mantém cinco semanas como referência, com uma entrega executável por etapa. A escolha da stack para os serviços depende da validação das bibliotecas na primeira semana.

| Semana | Trabalho e entrega | Critério de conclusão |
|---|---|---|
| [1 — Contratos e viabilidade](docs/SPRINT-1.md) | Definir modelo da boleta, transições de estado, contratos REST/SOAP, conteúdo assinado e ameaças consideradas. Executar uma prova mínima de assinatura/verificação ECDSA e ML-DSA e de negociação TLS com os dois grupos previstos. | Contratos e vetores de mensagem disponíveis; algoritmos executados e grupo TLS negociado confirmado no ambiente escolhido. Limitações de suporte registradas antes de implementar os conectores. |
| [2 — Fluxo tradicional completo](docs/SPRINT-2.md) | Implementar API da gestora, persistência, custodiante REST, administrador SOAP e consulta de status. Integrar ECDSA e TLS tradicional, autorização, idempotência e conciliação. | Um script registra, envia, acompanha e concilia a operação em C1; testes cobrem rejeição, reenvio, conflito e divergência. |
| [3 — Perfis substituíveis](docs/SPRINT-3.md) | Exercitar JWS, WS-Security clássico, TLS híbrido e políticas por integração. Instrumentar tempos, tamanhos, recursos e mecanismos efetivamente utilizados. | Células elegíveis verificadas, SOAP PQ classificado como bloqueado e mensagens inválidas recusadas, inclusive quando falta uma assinatura no perfil duplo. |
| [4 — Migração e piloto](docs/SPRINT-4.md) | Implementar rotação de chaves, ativação de políticas e transição de conexões e mensagens. Testar incompatibilidade e tentativa de downgrade. Executar o piloto e fixar os parâmetros da coleta. | Migração e rotação ocorrem sob carga com rastreabilidade, sem perda ou duplicidade; falhas são explícitas; protocolo final e scripts estão prontos para repetição. |
| [5 — Experimentos e entrega](docs/SPRINT-5.md) | Executar a coleta reduzida da [ADR 0004](docs/adr/0004-recorte-coleta-final.md), com a migração em primeiro lugar, num host nativo. Gerar análise comparativa, tabela de custo de compatibilidade, limitações, instruções de execução e roteiro de demonstração. | Dados brutos, configurações e relatório permitem reproduzir e interpretar os resultados; demonstração atende aos critérios do MVP. |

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
5. **Exercitar a transição:** manter carga constante, com operações em trânsito, na troca de binding v1→v2, nas migrações C1→C2 a C1→C6 e na rotação de chaves, como na [matriz da Sprint 4](docs/sprint-4/README.md). Registrar janela, política aplicada e tempo de convergência. Conferir que instruções e registros finais correspondem sem perdas ou duplicidades; incompatibilidade e downgrade devem produzir falhas explícitas.

### Análise e reprodução

Reportar mediana, intervalo interquartil e p95 das latências; média e desvio-padrão de vazão e recursos entre execuções; e sobrecarga de tempo e bytes em relação a C1, sob condições equivalentes. A unidade independente de análise é a **execução**, não cada requisição. Calcular intervalos de confiança de 95% por bootstrap com 10.000 reamostragens entre execuções, inclusive para as razões em relação à referência. Manter os valores atípicos e discutir sua influência.

O desempenho é comparativo, sem limite absoluto de aprovação previamente definido. Separar o custo da primitiva, medido sem serialização, do custo do perfil (que inclui representação e, em DUAL, duas verificações). ES256 e ML-DSA-65 não são níveis de segurança equivalentes. Diferenças entre bibliotecas, variabilidade do ambiente, carga sintética e ausência de HSM limitam a generalização para produção.

A implementação deverá reunir em `bench/` o manifesto do ambiente, configurações, sementes, scripts de execução e análise, dados brutos, tabelas e gráficos gerados. O relatório identificará a revisão do código e os parâmetros de cada experimento. Um comando documentado deverá reproduzir a coleta e a análise.
