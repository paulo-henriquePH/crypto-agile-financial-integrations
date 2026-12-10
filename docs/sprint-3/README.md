# Sprint 3 — perfis pós-quânticos e formatos padronizados

A Sprint 3 trocou o envelope próprio pelos formatos que um participante real já usaria: JWS General JSON no REST e XML Signature com WS-Security no SOAP ([ADR 0002](../adr/0002-formatos-migracao.md)). Com o formato fixo, rodamos o fluxo financeiro nas seis configurações do REST (C1 a C6) e nas duas possíveis no SOAP (C1 e C4), cada uma com política estática. Assim, ML-DSA-65, o perfil duplo e o TLS híbrido passaram a ser usados em operações reais do laboratório, e não só em provas isoladas.

Isso permite separar dois custos. Comparar o envelope próprio com JWS e WS-Security, mantendo ECDSA e TLS, mede o custo de mudar o formato. Comparar os perfis dentro do JWS mede o custo de mudar a assinatura. A tabela de bytes abaixo é o primeiro resultado da pergunta de pesquisa.

## O que ficou pronto

- **REST C1–C6:** a operação chegou a `SETTLED` nas seis configurações, nos enlaces gestora–plataforma e plataforma–custodiante. Em C4, C5 e C6, o grupo X25519MLKEM768 foi observado nas duas pontas durante o próprio fluxo financeiro.
- **SOAP C1 e C4:** registro e consulta no administrador com WS-Security ECDSA, operação `SETTLED` e conciliação `MATCHED`, inclusive com TLS híbrido nos três enlaces.
- **Testes negativos:** assinatura inválida, chave ou contexto errado e mensagem dupla sem uma das assinaturas são recusados. Grupos TLS incompatíveis falham sem cair para um grupo mais fraco.
- **Instrumentação por camada:** cada troca registra tempos de canonicalização, assinatura, verificação, serialização e transporte, além de bytes e dos mecanismos efetivamente usados ([dicionário de medidas](medidas.md)).
- **Regressão:** o fluxo clássico da Sprint 2 continuou passando nas sete suítes.

## Bytes do corpo HTTP por configuração

| Configuração | Plataforma REST pedido / resposta | Custodiante REST pedido / resposta | Administrador SOAP pedido / resposta |
|---|---:|---:|---:|
| v1 clássico (envelope próprio, ECDSA) | 1104 / 1285 | 1193 / 796 | 1961 / 2067 |
| v2 clássico (JWS ES256, WS-Security ECDSA) | 1456 / 1697 | 1574 / 1045 | 2701 / 2796 |
| v2 ML-DSA-65 no REST, SOAP ECDSA | 5786 / 6027 | 5905 / 5375 | 2701 / 2796 |
| v2 duplo no REST (ES256 e ML-DSA-65), SOAP ECDSA | 6058 / 6288 | 6165 / 5657 | 2701 / 2796 |

Adotar os formatos padronizados custa de 31% a 38% a mais no corpo em relação ao envelope próprio, com o mesmo ECDSA. Trocar ES256 por ML-DSA-65 acrescenta cerca de 4,3 KB por mensagem, porque a assinatura tem 3.309 bytes e vai em Base64url. Passar de ML-DSA para o perfil duplo custa só mais 260 a 280 bytes. Os valores não incluem cabeçalhos HTTP nem tráfego TLS.

## O que ficou bloqueado

O SOAP pós-quântico (C2, C3, C5 e C6 no SOAP) não roda. O identificador de ML-DSA para XML Signature ainda é um draft, e nem o SignXML nem o nosso conector WS-Security o aceitaram. Registramos esses quatro casos como lacuna de compatibilidade: não foram medidos, imputados nem substituídos pelo envelope antigo. Nas configurações pós-quânticas do REST, o enlace SOAP continua clássico, e isso é dito por enlace.

## Limites

As políticas eram estáticas. Mudar de perfil com operações em andamento ficou para a Sprint 4. Os tempos foram medidos com imagens `amd64` emuladas num Mac com Apple Silicon. Por isso não servem de referência, e os contadores de segmentos TCP ficaram indisponíveis.

## Como reproduzir

Em checkout limpo, com os pré-requisitos do [roteiro](../../scripts/verify-sprint3/README.md):

```sh
python3 -B scripts/verify-sprint3/verify.py --rfc9964 /caminho/rfc9964.txt --report /tmp/cafi-s3.json
python3 -B scripts/verify-sprint3/verify.py --counterproof --report /tmp/cafi-s3-contraprova.json
```

O primeiro comando deve terminar com saída 0 e nenhum teste pulado. O segundo deve terminar com saída 1, porque remove de propósito um testemunho do grupo TLS. Comandos exatos, revisões, hashes, resultados por célula e a evidência de cada tarefa estão no [registro de evidências](evidence/registro.md). A [apresentação](apresentacao/README.md) resume a sprint em slides.
