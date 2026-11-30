# Sprint 3 — revisão de partida e matriz de aceite

**Estado: planejado.** A base documental da branch é `develop` em `34fabca`. Há duas revisões de referência, com alcances diferentes:

| Referência | O que pode ser usado como baseline |
|---|---|
| [Sprint 1: congelamento e compatibilidade](../sprint-1/README.md#congelamento-e-compatibilidade), `d715c2c2980b34ddab6fe62322a6f5f569e669b1` | OpenAPI da plataforma e do custodiante, WSDL/XSD do administrador, envelopes, schemas de domínio, fixtures, bytes JCS/C14N e [corpus assinado](../../contracts/vectors/signed/). Os 27 casos do corpus cruzam três interfaces, três perfis e pedido/retorno/erro. Exemplos estruturais não são oráculos criptográficos. |
| [Índice da Sprint 2](../sprint-2/README.md) e [S2-15](../sprint-2/evidence/s2-15.json), `db10dec4a395de2b9d82cc1b3c1ae8db8dcd5730` | `py -B scripts/verify-sprint2/verify.py`: repetição independente em checkout limpo antes/depois, saída 0, sete suítes, zero skips, Docker Linux amd64 local. C1 v1: TLS 1.3/X25519, `TLS_AES_256_GCM_SHA384`, mTLS tradicional e ECDSA. A mesma operação chegou a `SETTLED`/`MATCHED` passando pelos três enlaces. Não foi CI. |

As provas de primitivas da Sprint 1 e os gates S2-02/S2-03 (corpos e trocas mínimas nos dois grupos) sustentam a [escolha da stack](../adr/0001-stack.md). Não são execução financeira de C2–C6. A S2-14 foi executada em árvore suja; sua contraprova do runner não foi repetida na S2-15.

**Ponto de intervenção:** a [fronteira C1](../sprint-2/c1.md) concentra política por direção, provisionamento, assinatura e sessão direta h11/OpenSSL em [c1/](../../c1/). A plataforma já tem listener, clientes, workers de custódia, administrador e conciliação; [os serviços](../../services/) de custódia e administração mantêm bases próprias. Generalizar as fronteiras e a configuração desses processos, sem mover decisão financeira para o transporte ou substituir PostgreSQL por mocks.

## Matriz de aceite operacional

Cada célula abaixo é um **caso pendente**, identificado no futuro relatório por configuração e protocolo. Em cada linha usar uma política estática por enlace, provisionada antes da execução isolada. REST compreende **ambos** os enlaces (gestora→plataforma e plataforma→custodiante); SOAP é plataforma→administrador. Cada seta inclui o caminho de volta.

| Configuração | Grupo TLS exigido | Perfil de mensagem | REST/JSON (S3-05/08) | SOAP/XML (S3-06/08) |
|---|---|---|---|---|
| C1 | X25519 | ECDSA | C1-REST | C1-SOAP |
| C2 | X25519 | ML_DSA | C2-REST | C2-SOAP |
| C3 | X25519 | DUAL | C3-REST | C3-SOAP |
| C4 | X25519MLKEM768 | ECDSA | C4-REST | C4-SOAP |
| C5 | X25519MLKEM768 | ML_DSA | C5-REST | C5-SOAP |
| C6 | X25519MLKEM768 | DUAL | C6-REST | C6-SOAP |

**Para preencher uma célula**, correlacionar `runId`, caso, enlace, operação, tentativa, `messageId` e `requestMessageId` a estes testemunhos:

1. **Contrato real:** criação e consulta da plataforma, submissão e consulta do custodiante; `RegisterOperation` e `GetOperation` SOAP 1.2. Verificar pedidos, resultados e pelo menos um `ERROR` pós-autenticação por interface (no SOAP, `Fault/Detail/Message`). Falha de handshake ou parsing pode impedir resposta assinada. Não inferir ausência por HTTP ou Fault externo.
2. **Proteção efetiva:** política e versão locais, identidade do par, algoritmos e `keyId` realmente usados para assinar e verificar; grupo lido da conexão do próprio POST em cliente **e** servidor, versão, suíte e algoritmo do certificado. Ausência de observação, divergência ou fallback invalida a célula.
3. **Negativos:** T05/T07/T08 em cada célula, T06 nas quatro células DUAL. Em cada direção, rejeitar conteúdo adulterado ou expirado, contexto ou chave indevidos; para DUAL retirar primeiro ECDSA, depois ML-DSA e invalidar cada uma separadamente. Verificar recusa integral inclusive no retorno e no erro, sem efeito, projeção ou autorização de reenvio indevidos. T14 exige tanto interoperabilidade com os vetores como as doze execuções; uma não substitui a outra.

## Limites e decisões em aberto

- Manter v1, as rotas/ações e a região assinada; sem campos de telemetria no wire. A plataforma autentica e assina como plataforma, preserva a gestora no negócio. TLS híbrido muda o estabelecimento de chaves, não o certificado nem a autenticação mútua.
- Confirmar em S3-02 a representação local das políticas imutáveis e dos vários `keyId` por direção; em S3-06, o cálculo de admissão do snapshot SOAP com respostas ML-DSA/DUAL ainda dentro de 256 KiB; em S3-07, a fonte de bytes/pacotes TLS e recursos por processo. Nenhuma dessas questões autoriza mudar limite, contrato ou método. Se a solução exigir mudança, bloquear, apresentar alternativas, impacto e ADR conforme o [fluxo de decisões](../../.context/decisoes.md); atualizar SPEC e, se mudar fronteira, o [modelo de ameaças](../security/threat-model.md) antes de prosseguir.
- **Sprint 4:** ativação/janela de políticas, conexões antigas, rotação, operações em trânsito, migração sob carga (T10/T11) e piloto. **Sprint 5:** coleta definitiva, estatística comparativa, relatório e demonstração final. O aceite desta matriz não encerra T01–T14 do MVP.
