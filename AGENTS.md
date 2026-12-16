# Instruções para agentes

Este repositório contém o projeto acadêmico **Crypto-Agile Financial Integrations**. O [README](README.md) apresenta o projeto e a metodologia experimental; a [SPEC](SPEC.md) define os requisitos técnicos e os critérios de entrega.

## Contexto por tarefa

Leia os arquivos de contexto pertinentes antes de propor ou executar uma mudança. Eles indicam as fontes do projeto; não substituem a SPEC, os contratos, as ADRs ou as evidências.

| Assunto | Contexto |
|---|---|
| Objetivo, entregas comprovadas e próximos marcos | [Projeto](.context/projeto.md) |
| Domínio, contratos REST/SOAP e segurança | [Arquitetura e contratos](.context/arquitetura.md) |
| Decisões técnicas e validação da stack | [ADRs](.context/decisoes.md) |
| Testes, reprodução e critérios de entrega | [Verificação e evidências](.context/verificacao.md) |

## Regras de trabalho

- Limite a mudança à tarefa solicitada. Preserve alterações existentes e a separação entre o que foi demonstrado na Sprint 1 e o que está previsto para o MVP.
- Se uma alteração afetar contratos, segurança ou resultados experimentais, atualize a SPEC e registre a justificativa em uma ADR em `docs/adr/`, conforme o [fluxo de decisões](.context/decisoes.md). Não crie uma ADR apenas porque começou uma nova sprint.
- Não substitua silenciosamente a baseline de contratos da Sprint 1. Avalie a compatibilidade e, se houver quebra, explicite a versão e a migração, atualize os vetores e repita as verificações afetadas.
- Não invente resultados nem trate testes não executados ou pulados como aprovados. Na entrega, indique o que foi verificado e o que permanece pendente.
- Use apenas dados sintéticos. Não versione segredos, chaves privadas ou relatórios locais não sanitizados.

## Commits e Gitflow

### Conventional Commits

- Execute as verificações pertinentes antes de registrar a entrega em commits locais. Se uma verificação obrigatória falhar ou não puder ser executada, informe o bloqueio. A pedido explícito do usuário, registre o trabalho em um commit provisório para retomada, deixando claro quais verificações faltam. O commit provisório não significa aceite nem libera coleta oficial, merge ou release.
- Faça commits pequenos e coesos no formato `<tipo>(<escopo opcional>): <descrição>`, como `docs(agentes): documentar política de Gitflow`. Use tipos como `feat`, `fix`, `docs`, `test`, `refactor`, `build`, `ci` e `chore`. Indique quebras de compatibilidade com `!` e explique o impacto e a migração no rodapé `BREAKING CHANGE:`.
- Mantenha a mensagem em uma ou duas linhas: o assunto e, se necessário, uma linha curta de complemento. Não adicione `Co-Authored-By`, menção a IA ou outro rodapé de atribuição, inclusive em commits de merge.
- Revise o diff preparado para o commit (`git diff --cached`) e inclua apenas arquivos ou trechos desta tarefa. Não inclua mudanças preexistentes nem reescreva histórico compartilhado.

### Branches e integração

| Branch | Origem ou entradas | Papel ou destino |
|---|---|---|
| `main` | Recebe somente merges diretos de `release/*` e `hotfix/*`, sem PR | Mantém as versões estáveis; marque cada lançamento com uma tag `vX.Y.Z`. |
| `develop` | Aceita commits e pushes diretos e merges de branches de trabalho, releases e hotfixes | Base para o trabalho da próxima versão. |
| `feature/*`, `fix/*`, `docs/*`, `chore/*` | `develop` | Merge em `develop` ao final da tarefa, após confirmação do usuário. |
| `release/*` | `develop` | Merge direto em `main` e reintegração em `develop`, ambos sem PR. |
| `hotfix/*` | `main` | Merge direto em `main` e reintegração em `develop`, ambos sem PR. Se houver `release/*` ativa, reintegre a correção nela por PR. |

- Antes de editar, confirme a branch de trabalho. Use nomes descritivos em minúsculas, com hífens (ex.: `docs/politica-gitflow`). Preserve branches existentes e não troque de branch se isso puder deslocar alterações de outra tarefa.
- Não crie commits de trabalho em `main`. Integre apenas por merge direto de `release/*` ou `hotfix/*`, sem pull request (PR), após revisão e aprovação das verificações obrigatórias. Em `develop`, commits diretos seguem a regra de verificações acima, inclusive para trabalho provisório; push só com autorização explícita. Não faça force push em branches compartilhadas.
- Ao final de uma tarefa feita em branch de trabalho, depois das validações e do commit, pergunte ao usuário se pode fazer o merge, indicando as branches de origem e destino. Aguarde a confirmação explícita antes de executar o merge. Sem confirmação, deixe a branch sem merge. A confirmação do merge não autoriza push.
- Só faça push (incluindo publicação de branches ou tags), abra PRs ou execute merges quando o usuário solicitar.
