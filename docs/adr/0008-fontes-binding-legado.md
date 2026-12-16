# ADR 0008 — Verificar as fontes do binding legado

**Status:** correção do verificador, com novo ensaio pendente. **Data:** 2026-12-16.

O [contrato v1](../../contracts/messages/README.md) transporta assinaturas ECDSA P-256 em DER, de largura variável. JWS e WS-Security v2 transportam ECDSA em `r||s` de 64 bytes. Um ensaio WSL2 passou no oráculo financeiro, mas o gate de fontes aplicou 64 bytes aos dois bindings. Isso invalidou a tentativa. A primeira troca inválida de uma conexão persistente também impediu o registro de sua posição, gerando falsos diagnósticos de handshake nas trocas seguintes.

O comparador agora confere o formato esperado a partir da política, não do relato do par. Para ECDSA legado, valida o intervalo estrutural DER P-256 de 8–72 bytes, o algoritmo e a largura da chave; isso não substitui a verificação criptográfica do serviço. Para v2 e ML-DSA, mantém os requisitos exatos. Confere bilateralmente algoritmos, IDs e larguras da assinatura. A sequência e os contadores da sessão usam todas as trocas observadas; uma fonte inválida continua invalidando a tentativa e não transforma a troca seguinte em handshake.

Nenhuma alteração de contrato, imagem, formato de captura, política ou carga. O replay diagnóstico pode ler trilhas seladas, mas não reclassifica tentativas inválidas nem libera a etapa de bytes. Para aceitar a execução, use rascunho e campanha novos na revisão corrigida e obtenha o parecer independente do novo selo.
