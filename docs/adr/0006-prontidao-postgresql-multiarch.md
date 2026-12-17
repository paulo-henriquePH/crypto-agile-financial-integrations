# ADR 0006 — Identidade do PostgreSQL no ensaio de contingência

**Status:** implementada; validação na topologia pendente. **Data:** 2026-12-16.

## Contexto

Em Docker Desktop com WSL2, a consulta da imagem fixada com `docker image inspect --platform linux/amd64` retornou o `.Id` aprovado para essa variante. A inspeção do contêiner ativo retornou em `.Image` o digest do índice multiarch fixado. O runner anterior comparava os dois campos diretamente e encerrou a tentativa de `binding` antes de emitir ordens. O selo recuperável documenta uma tentativa inválida, não prova a variante executada nem o sucesso do ensaio.

## Decisão

Manter a referência do índice existente, a plataforma `linux/amd64` do Compose, `pull_policy: never` e a revalidação do `.Id` local contra o adendo. Para o contêiner em execução, exigir a referência fixada em `.Config.Image`, `.Image` igual ao índice fixado ou ao ID aprovado, e `.ImageManifestDescriptor` com o digest aprovado e plataforma `linux/amd64`. Registrar a referência, o digest observado e a plataforma junto aos limites e à prontidão, sem registrar outros campos arbitrários de `inspect`. Para os demais serviços, manter a igualdade direta de `.Image` com o ID aprovado.

Aceitar o índice sozinho não distingue variantes. Usar apenas o ID da variante na configuração do Compose altera a referência e pode não ser endereçável no daemon. Se o descritor do contêiner faltar ou divergir, falhar antes da carga.

## Consequências

Nenhuma mudança de imagem, contrato, carga, controle financeiro, ordem das etapas ou critério de coleta oficial. A correção muda a revisão do runner: preparar novo rascunho, abrir nova campanha, preservar a tentativa anterior e submeter o novo selo à revisão. Os testes offline cobrem aceitação da variante certa e rejeição do índice sem testemunho, digest/plataforma errados, destino incorreto e limites divergentes; não substituem o ensaio real.
