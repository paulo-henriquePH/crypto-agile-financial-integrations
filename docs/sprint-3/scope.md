# Sprint 3 — revisão de partida e matriz de aceite

**Estado inicial: matriz de aceite documental; execução integral pendente.** Este documento preserva os critérios de partida; o [encerramento da Sprint 3](README.md) registra o que passou e o que ficou bloqueado.

A base do planejamento da Sprint 3 foi `develop` em `34fabca`; a revisão preparatória posterior de formatos partiu de `531e61546da5b7b9e992c336b2a01a0fbc48a854` e está na branch `feature/referencia-migracao-assinaturas` em `2e005a9270304e66fb85578cb3f65cabdaf0573b`. Há referências com alcances diferentes:

| Referência | O que pode ser usado como baseline |
|---|---|
| [Sprint 1: congelamento e compatibilidade](../sprint-1/evidence/registro.md#congelamento-e-compatibilidade), `d715c2c2980b34ddab6fe62322a6f5f569e669b1` | OpenAPI da plataforma e do custodiante, WSDL/XSD do administrador, envelopes, schemas de domínio, fixtures, bytes JCS/C14N e [corpus assinado](../../contracts/vectors/signed/). Os 27 casos do corpus cruzam três interfaces, três perfis e pedido/retorno/erro. Exemplos estruturais não são oráculos criptográficos. |
| [Índice da Sprint 2](../sprint-2/README.md) e [S2-15](../sprint-2/evidence/s2-15.json), `db10dec4a395de2b9d82cc1b3c1ae8db8dcd5730` | `py -B scripts/verify-sprint2/verify.py`: repetição independente em checkout limpo antes/depois, saída 0, sete suítes, zero skips, Docker Linux amd64 local. C1 v1: TLS 1.3/X25519, `TLS_AES_256_GCM_SHA384`, mTLS tradicional e ECDSA. A mesma operação chegou a `SETTLED`/`MATCHED` passando pelos três enlaces. Não foi CI. |
| [Revisão preparatória v2](evidence/registro.md#revisão-preparatória--referência-de-migração) e [ADR 0002](../adr/0002-formatos-migracao.md), `2e005a9270304e66fb85578cb3f65cabdaf0573b` | Quatro fluxos em X25519 (v1 clássico, v2 clássico, v2 REST ML-DSA e v2 REST DUAL com SOAP clássico), bytes de corpo e provas cruzadas no recorte do roteiro. Relatório da execução sobre árvore modificada; não comprova TLS híbrido, negativos integrais por célula, medidas de desempenho ou conclusão de S3-05–08. |

As provas de primitivas da Sprint 1 e os gates S2-02/S2-03 (corpos e trocas mínimas nos dois grupos) sustentam a [escolha da stack](../adr/0001-stack.md). Não são execução financeira de C2–C6. A S2-14 foi executada com alterações não commitadas; sua contraprova do runner não foi repetida na S2-15.

**Ponto de intervenção:** a [fronteira C1](../sprint-2/c1.md) concentra política por direção, provisionamento, assinatura e sessão direta h11/OpenSSL em [c1/](../../c1/). A plataforma já tem listener, clientes, workers de custódia, administrador e conciliação; [os serviços](../../services/) de custódia e administração mantêm bases próprias. Generalizar as fronteiras e a configuração desses processos, sem mover decisão financeira para o transporte ou substituir PostgreSQL por mocks.

## Matriz de aceite operacional

Esta matriz orienta o aceite da sprint, não reclassifica a prova preparatória. Usar uma política estática por enlace, provisionada antes da execução isolada. REST compreende **ambos** os enlaces (gestora→plataforma e plataforma→custodiante) em JWS; SOAP é plataforma→administrador em WS-Security. Cada seta inclui o caminho de volta. O [binding v2](../../contracts/v2/) não substitui os vetores e a reprodução C1 v1.

| Configuração | Grupo TLS exigido | Perfil de mensagem | REST/JSON (S3-05/08) | SOAP/XML (S3-06/08) |
|---|---|---|---|---|
| C1 | X25519 | ECDSA | C1-REST | C1-SOAP |
| C2 | X25519 | ML_DSA | C2-REST | Bloqueado — URI em draft |
| C3 | X25519 | DUAL | C3-REST | Bloqueado — depende de ML-DSA SOAP |
| C4 | X25519MLKEM768 | ECDSA | C4-REST | C4-SOAP |
| C5 | X25519MLKEM768 | ML_DSA | C5-REST | Bloqueado — URI em draft |
| C6 | X25519MLKEM768 | DUAL | C6-REST | Bloqueado — depende de ML-DSA SOAP |

| Células | Tasks responsáveis | Testemunho previsto para o aceite |
|---|---|---|
| C1-REST, C2-REST, C3-REST | S3-02–05/08 | Dois enlaces REST em X25519; pedidos, retornos, erro assinado, negativos e TLS pareado; C3 exige recusa de cada assinatura ausente/inválida. |
| C4-REST, C5-REST, C6-REST | S3-02–05/08 | Mesmos testemunhos nos dois enlaces em X25519MLKEM768; C6 exige recusa de cada assinatura ausente/inválida. |
| C1-SOAP, C4-SOAP | S3-02–04/06/08 | Registro, consulta, Fault assinado, negativos e TLS pareado em X25519 ou X25519MLKEM768 respectivamente. |
| C2/C3/C5/C6-SOAP | S3-06/08 | Bloqueio de compatibilidade identificado por configuração e URI/perfil, sem medir, imputar zero ou usar envelope v1 como substituto. |

**Para preencher uma célula**, correlacionar `runId`, caso, enlace, operação, tentativa, `messageId` e `requestMessageId` a estes testemunhos:

1. **Contrato real:** criação e consulta da plataforma, submissão e consulta do custodiante; `RegisterOperation` e `GetOperation` SOAP 1.2. Verificar pedidos, resultados e pelo menos um `ERROR` pós-autenticação por interface (no SOAP v2, `Fault/Detail/SignedContent`). Falha de handshake ou parsing pode impedir resposta assinada. Não inferir ausência por HTTP ou Fault externo.
2. **Proteção efetiva:** política e versão locais, identidade do par, algoritmos e `keyId` realmente usados para assinar e verificar; grupo lido da conexão do próprio POST em cliente **e** servidor, versão, suíte e algoritmo do certificado. Ausência de observação, divergência ou fallback invalida a célula.
3. **Negativos:** T05/T07/T08 em cada célula elegível, T06 nas duas células REST DUAL. Em cada direção, rejeitar conteúdo adulterado ou expirado, contexto ou chave indevidos; para DUAL retirar primeiro ECDSA, depois ML-DSA e invalidar cada uma separadamente. Verificar recusa integral inclusive no retorno e no erro, sem efeito, projeção ou autorização de reenvio indevidos. Em T14, vetores e execuções não se substituem; registrar separadamente as células bloqueadas.

## Limites e decisões em aberto

- Preservar v1 para reprodução. Não acrescentar telemetria ao wire. A plataforma autentica e assina como plataforma, preserva a gestora no negócio. TLS híbrido muda o estabelecimento de chaves, não a autenticação mútua.
- Seguir as condições da [ADR 0002](../adr/0002-formatos-migracao.md) para reconsiderar SOAP PQ. Em S3-07, definir a fonte de bytes/pacotes TLS e recursos por processo. Nenhuma dessas questões autoriza mudar limite, contrato ou método sem revisão.
- **Sprint 4:** ativação/janela de políticas, conexões antigas, rotação, operações em trânsito, migração sob carga (T10/T11) e piloto. **Sprint 5:** coleta definitiva, estatística comparativa, relatório e demonstração final. O aceite desta matriz não encerra T01–T14 do MVP.
