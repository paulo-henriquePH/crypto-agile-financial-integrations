# ADR 0004 — Recorte da coleta final, ambiente nativo e custo de compatibilidade

**Status:** aceita. **Data:** 2026-12-10.

## Contexto

O plano de avaliação do README previa 30 execuções por cenário, 10.000 amostras de primitivas, 1.000 handshakes e 5.000 ciclos por execução, além de RTT emulado de 20 e 80 ms e concorrência de 1, 8 e 32 clientes. O piloto da Sprint 4 manteve esses valores como ponto de partida da Sprint 5.

Os feedbacks das Sprints 2 e 3 pediram que o grupo decidisse o que é essencial para responder à pergunta de pesquisa, priorizando a migração sobre o volume da coleta. Na Sprint 4 a migração passou a funcionar: as nove transições da matriz rodaram com operações em trânsito e foram repetidas em checkout limpo. Resta apenas a Sprint 5. O piloto também mostrou dois limites do ambiente usado até agora. As imagens são `linux/amd64` emuladas num Mac com Apple Silicon, e cinco séries passaram de 15% de variação entre repetições.

Os feedbacks também apontaram que o custo de compatibilidade aparece na pergunta, mas não nas métricas. Até aqui medíamos tempo e bytes.

## Alternativas

- **Manter o protocolo completo.** Não cabe no prazo. A primeira coisa a ficar de fora seria a repetição da migração, que é justamente o que responde à pergunta.
- **Recompilar as imagens para `arm64` e medir no Mac.** Resolve a emulação, mas troca a stack de referência na última sprint e exige revalidar wheels e OpenSSL.
- **Medir só tempo e bytes.** Deixaria o custo de compatibilidade sem métrica, que foi o ponto levantado nos dois feedbacks.

## Decisão

**1. A coleta da Sprint 5 segue esta ordem de prioridade.** Só se passa para o item seguinte quando o anterior estiver completo.

| Prioridade | Série | Tamanho |
|---|---|---|
| 1 | Matriz de migração (binding v1→v2, C1→C2…C6, rotação em C1/C2/C3) | 5 repetições da matriz completa, cada célula com 13 ordens e ativação no meio da carga |
| 2 | Bytes por célula e custo de compatibilidade | Uma medição por célula (os bytes são determinísticos) e a tabela de compatibilidade descrita abaixo |
| 3 | Tempo da operação equivalente (`BENCH_ECHO`) em REST C1–C6 e SOAP C1/C4, conexões novas e persistentes | 10 execuções por cenário, 1.000 ciclos após 100 de aquecimento, loopback e 1 cliente |
| 4 | Primitivas e handshake C1 × C4 | 10 execuções, 1.000 amostras de primitivas e 200 handshakes por execução |

**2. Saem do escopo:** a grade de RTT 20/80 ms × 8/32 clientes e a rampa para estimar a vazão máxima. Os manifestos continuam versionados e podem ser usados se sobrar tempo, mas os resultados entram no relatório como exploratórios e separados da série principal. As 30 execuções viram 10, com intervalo de confiança por bootstrap entre execuções e a ressalva de que a amostra é pequena. O p99 também sai: com 1.000 ciclos por execução, ele se apoiaria em só dez amostras.

**3. O ambiente de coleta é um host Linux `amd64` nativo**, a mesma arquitetura fixada na [ADR 0001](0001-stack.md), com CPUs reservadas e sem outros contêineres rodando. Não recompilamos as imagens para `arm64`, porque isso trocaria a stack de referência (wheels fixados por hash e OpenSSL compilado) às vésperas da entrega. Se não houver host nativo disponível, os tempos medidos no Mac serão publicados só como descrição daquele ambiente. Nesse caso, as conclusões se apoiam em bytes, compatibilidade e continuidade da migração, que não dependem do processador. A comparação entre ML-DSA e ECDSA sob emulação não será tratada como resultado.

**4. O custo de compatibilidade tem quatro componentes**, cada um com uma forma de provocar e de medir:

| Componente | O que conta | Como é provocado | Como é medido |
|---|---|---|---|
| Mudança de contrato | O que um participante precisa alterar para falar a configuração nova: rota, tipo de mídia, ação SOAP, estrutura do envelope, chaves a distribuir | Comparação dos contratos v1 e v2 e dos perfis por enlace | Lista de mudanças por transição, separando as que quebram um par não migrado das que só exigem chave nova |
| Interoperabilidade entre implementações | Se uma biblioteca independente gera e verifica as nossas mensagens | Verificação cruzada nos dois sentidos com JWCrypto (JWS) e SignXML (XML Signature) | Matriz aceita / recusada / sem suporte por perfil e biblioteca, com versão |
| Bloqueios | Células que não podem ser executadas por falta de suporte | Tentativa de montar a célula com as bibliotecas fixadas | Número de células bloqueadas e causa; hoje são 4 de 12 (SOAP C2, C3, C5 e C6) |
| Atrito na transição | Trocas recusadas, interrompidas ou recuperadas por causa da ativação, e o tempo até todos os enlaces usarem a configuração nova | A própria matriz de migração e os controles negativos (par sem capacidade, perfil duplo incompleto, grupos TLS disjuntos) | Contagens do oráculo por célula (respostas interrompidas, recusas, recuperações por consulta, criações repetidas) e tempo de convergência por enlace |

Bytes e tempo continuam sendo medidos como antes. Eles formam o custo operacional; os quatro componentes acima formam o custo de compatibilidade.

## Consequências

- O relatório final responde primeiro se a migração gradual funciona sem perda nem duplicidade e quanto atrito ela gera. Só depois compara o desempenho dos perfis.
- Com 10 execuções, os intervalos de confiança ficam largos. Diferenças pequenas entre perfis podem ficar sem conclusão, e isso será dito no relatório.
- Sem a grade de RTT, não poderemos afirmar como a latência de rede amplia a diferença entre X25519 e X25519MLKEM768. Os bytes do handshake medidos em loopback continuam valendo.
- O `bench.pilot prepare` ainda gera os tamanhos de amostra do piloto e a suíte completa de 37 cenários. A seleção de cenários e os tamanhos acima precisam ser implementados e validados antes da coleta.
- A [SPEC §7](https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/SPEC.md#7-observabilidade-e-avaliação) e a [metodologia do README](../../README.md#metodologia-de-avaliação) foram atualizadas com este recorte. O [piloto](https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/bench/PILOTO.md) continua descrevendo como os manifestos foram calibrados.
