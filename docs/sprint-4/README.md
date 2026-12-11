# Sprint 4 — migração com operações em andamento

A Sprint 4 tratou o centro da pergunta de pesquisa: trocar a configuração criptográfica de uma integração sem parar o processamento. Cada enlace (gestora–plataforma, plataforma–custodiante e plataforma–administrador) passou a ter uma política versionada. O operador prepara a versão nova, os dois participantes provam que conseguem usá-la e só então a ativação é agendada para um instante A. A partir de A, mensagens e conexões novas usam a configuração nova. Trocas aceitas antes de A terminam na conexão antiga dentro de um prazo, e as conexões antigas são fechadas. Se uma resposta se perde no meio da troca, a plataforma consulta o destinatário sob a política nova em vez de reenviar às cegas.

Com isso, a migração gradual deixou de ser plano e passou a ser executada: nove transições rodaram com carga constante e operações em trânsito, sem perda e sem duplicidade. A Sprint 5 pode medir quanto essa migração custa.

## O que ficou pronto

**Matriz de migração.** Cada célula oferece 13 ordens, uma a cada 5 s, e ativa a política nova no meio da carga. Isso deixa pelo menos uma operação aceita antes de A e concluída depois.

| Transição | O que muda | Enlaces |
|---|---|---|
| binding v1 → v2 | Formato: envelope próprio → JWS / WS-Security, com ECDSA e X25519 | REST e SOAP |
| C1 → C2, C1 → C3 | Só a assinatura: ES256 → ML-DSA-65 ou perfil duplo | REST (o SOAP segue clássico) |
| C1 → C4 | Só o TLS: X25519 → X25519MLKEM768 | REST e SOAP |
| C1 → C5, C1 → C6 | Assinatura e TLS juntos | REST com assinatura e TLS; SOAP só com TLS |
| rotação em C1, C2 e C3 | Chave de assinatura nova, mesmo algoritmo | REST e SOAP (SOAP só em ECDSA) |

As nove células passaram com 117 ordens. Cada uma teve um débito, um crédito, registro no administrador e conciliação `MATCHED`. O verificador confere cada ordem pelo ID nas três bases, não só a contagem. Ele também exige que o grupo TLS e a política observados nas duas pontas sejam os esperados antes e depois de A. A matriz foi repetida por outra pessoa em checkout limpo e passou de novo, nove de nove. A contraprova, que apaga da trilha o grupo TLS observado, fez o verificador falhar, como esperado.

**Recuperação durante a ativação.** Testamos separadamente os casos em que a troca cruza o instante A:

- resposta perdida depois do commit no destinatário, recuperada por consulta sob a política nova, no REST e no SOAP;
- resposta emitida sob a política nova para um pedido aceito sob a antiga, na mesma conexão;
- ausência confirmada por consulta assinada, que autoriza exatamente um reenvio;
- criação da gestora com a resposta perdida durante a ativação, que pode ser repetida uma vez sob a política nova porque a gestora ainda não conhece o UUID da operação (regra na [ADR 0002](../adr/0002-formatos-migracao.md#criação-da-gestora-com-resposta-perdida-durante-a-ativação-s4-08));
- erros autenticados emitidos durante a ativação, sem efeito financeiro.

**Controles de borda.** Um preparo que falha não cria a versão nova. Um participante atrasado não consegue fazer uma nova requisição na sessão antiga depois de A. Uma chave revogada é recusada, e a janela da versão anterior fecha no horário definido. Nenhum desses casos cai para uma configuração mais fraca.

**Regressão.** A matriz da Sprint 3 (C1–C6 REST, C1/C4 SOAP e as sete suítes C1) continuou passando.

**Piloto de medição.** Rodamos 37 cenários, três vezes cada: operação equivalente REST/SOAP, handshakes, primitivas e duas migrações financeiras. O piloto serviu para calibrar a emulação de rede e conferir as fontes de medida. Os resultados de tempo descrevem só aquele ambiente.

## O que a migração revelou

Antes de passar, a matriz falhou em várias rodadas. Cada falha apontou um caso de compatibilidade que só aparece com tráfego em trânsito:

- uma resposta assinada sob a política antiga antes de A, mas lida depois, era verificada só pela política nova;
- uma mudança de política no meio da preparação de um envio podia travar a fila do custodiante ou do administrador;
- o limite de tamanho da resposta do administrador era calculado com a política carregada na inicialização, e uma resposta WS-Security válida passava do limite;
- a gestora que perde a resposta da criação não tem como consultar a operação, o que levou à regra de repetição única descrita acima;
- no corte de A, a plataforma às vezes interrompe a assinatura de uma resposta já em andamento. A gestora recebe o fechamento da conexão e recupera a operação por consulta.

Esses casos são parte do custo de compatibilidade da migração e entram na avaliação final, conforme a [ADR 0004](../adr/0004-recorte-coleta-final.md).

## Limites

- A carga é pequena: 13 ordens por célula, cerca de uma a cada 5 s. Ela prova continuidade com operações em trânsito, não comportamento sob estresse.
- O SOAP pós-quântico continua bloqueado. Nas migrações de assinatura, o enlace com o administrador permanece em ECDSA.
- As rodadas usaram imagens `amd64` emuladas. A coleta final deve rodar num host `amd64` nativo ([ADR 0004](../adr/0004-recorte-coleta-final.md)).
- A definição da S4-01 foi concluída; os testes posteriores cobriram parte das regras. A publicação dos tempos de convergência do T10 segue pendente de recuperar os relatórios aprovados. O [resumo técnico](evidence/encerramento.md) distingue a cobertura, as lacunas e a origem de cada rodada.
- Duas trilhas do piloto e parte da primeira captura da matriz só passaram depois de correções no verificador offline. A repetição independente também precisou de um ajuste no verificador e de uma correção numa sonda. As correções, as trilhas originais e as tentativas interrompidas estão no registro.

## Como reproduzir

Em checkout limpo, com Docker e a imagem de transporte preparada conforme as [instruções da stack](../../spikes/s2-03/README.md):

```sh
python3 -B scripts/verify-sprint4/matrix.py --seed 408 --output /tmp/cafi-s4/matriz
python3 -B scripts/verify-sprint4/matrix.py --counterproof /tmp/cafi-s4/matriz/binding-trace.json --output /tmp/cafi-s4/contraprova
```

O primeiro comando deve terminar com saída 0. O segundo deve terminar com saída 1, porque a contraprova remove de propósito um testemunho. O [plano da sprint](../SPRINT-4.md) e a [matriz de aceite](scope.md) descrevem os critérios. O [roteiro do piloto](../../bench/PILOTO.md) explica a calibração. Comandos de cada verificação, revisões, ambientes e hashes estão no [registro de evidências](evidence/registro.md) e nos relatórios de cada etapa em [`evidence/`](evidence/).
