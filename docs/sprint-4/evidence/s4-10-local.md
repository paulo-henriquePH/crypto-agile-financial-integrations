# S4-10 — repetição independente

## Primeira tentativa

O revisor partiu do commit `f92c27081406f50215db9e9606f8c7913b117e48` em checkout limpo. A matriz usou semente 408. As imagens foram reconstruídas com Docker e rede de compilação desativada. O Dockerfile temporário da plataforma instalou o wheel de psycopg a partir do arquivo local com o mesmo hash exigido pela candidata. O checkout de teste conservou os arquivos versionados.

Na célula binding, o administrador assinou uma resposta no formato legado antes do corte e o guard interrompeu a emissão. A trilha registrou uma assinatura ECDSA DER de 71 bytes, uma serialização e zero chamadas de envio. A verificação offline passou a reconhecer a assinatura já preparada segundo o perfil legado da política v1 e manteve o requisito de zero envio. A trilha original passou no replay com essa correção. O teste negativo de largura inválida continuou reprovando.

A célula C1→C2 falhou com 11 confirmações, um timeout e uma oferta descartada. O log do macOS registrou hibernação de emergência às 01:56:34 BRT, com 1% de bateria, e retomada às 03:00:16. Entre as admissões observadas de A1 e A3, o relógio de parede avançou 3.829,96 s e o monotônico avançou 26,57 s. A primeira tentativa foi interrompida para preservar o diagnóstico. Essa célula exige nova execução nominal. Os 22 contêineres externos ao piloto estão ativos novamente.

## Tentativa com suspensão inibida

O revisor reiniciou a matriz em checkout limpo com `caffeinate -i -s` às 06:10:17 UTC. Aos 06:10:49 UTC, o macOS voltou a indicar alimentação por bateria a 2%. O monitor encerrou o processo da matriz com SIGINT para evitar repetir o teste durante outra hibernação. Ambas as tentativas terminaram com saída 130 e removeram os recursos Compose que haviam criado. O checkout do revisor permaneceu limpo e no mesmo commit. Nenhuma tentativa nominal completa, contraprova da S4-10 ou coleta curta foi aprovada até esse ponto.

## Repetição após estabilizar a alimentação

Na rodada iniciada às 11:15:34 UTC, as nove células confirmaram 117 ordens, com zero skips. O verificador aprovou sete. Em C1→C3, o emissor consultou uma decisão v1 antes do corte, recebeu a leitura após A e recusou a emissão pelo limite de tempo. A sonda não sabia registrar esse caminho. Em C1→C4, o fechamento remoto de uma conexão ociosa ficou visível depois de expirar o prazo de leitura. A sonda não registrou esse tipo de encerramento. SHA-256 do sumário reprovado `eb33a64d59dc4d5752377f60b75dfa1dbe38c1473541642bc9bcc209f45d8220`.

O revisor preparou uma nova cópia do commit `f92c27081406f50215db9e9606f8c7913b117e48` com um patch de nove arquivos restrito a sondas, verificadores e testes. SHA-256 do patch `8bf102ba38df7b7687f0fc5d43ee17ec05d5c9327f8f3e34cbee2781b3855475`. O verificador exige que o limite registrado pela sonda seja igual a A na política persistida. O encerramento ocioso só é aceito após uma troca concluída e com prova do prazo de leitura expirado, sem nova admissão e sem bytes de entrada ou de saída. Um teste com mTLS reproduziu o encerramento. Os testes de oráculo recusaram mutações dos contadores e do prazo. O patch permaneceu idêntico durante a nova matriz.

### Matriz nominal e contraprova aprovadas

A nova matriz rodou de 11:57:46 a 12:24:55 UTC em 10 de dezembro de 2026. O checkout partiu de `f92c270`, com a instrumentação descrita acima. O fingerprint `48e094b58ef080e479dcb70af43871d72e8a785479c13cf14a8afcb6e181ce32` permaneceu igual. O Mac rodou o Compose no OrbStack com imagens Linux amd64, o mesmo PostgreSQL 17.7 pinado e compilação offline com wheel verificado. O comando nominal `python3 -B scripts/verify-sprint4/matrix.py --seed 408 --output "$RUN/matrix"` retornou 0. Passaram nove de nove células, com 117 ordens confirmadas e conciliadas e zero skips. Em C1→C4, a sonda registrou uma recusa real no custodiante ligada ao limite de emissão. SHA-256 de `matrix.json` `be0fa480b3a48ba2afbb0f5d206bc619e606bdf1f8fd4d246dfbd9500a618581`.

A execução separada `python3 -B scripts/verify-sprint4/matrix.py --counterproof "$RUN/matrix/binding-trace.json" --output "$RUN/counterproof"` retornou 1 pela ausência do grupo TLS observado pelo custodiante, com zero skips. SHA-256 de `counterproof.json` `ee4b5957822aaa934518367ee20a34cb4e25595c72e430515e3b1f3e5af95065`.

### Coleta curta com as imagens do manifesto

Em checkout limpo de `f92c270`, com a interface externa desligada e os 22 contêineres externos pausados, o revisor executou `python3 -B -m bench.pilot run --suite /var/tmp/cafi-s409-frozen --replay --short-replay --output "$RUN/collect"` com os 37 cenários congelados. A coleta ocorreu de 12:38:42 a 12:50:04 UTC. O sumário retornou 1, com 36 cenários válidos. As duas migrações confirmaram 26 ordens. A migração C1→C4 ficou inválida embora tenha confirmado 13 de 13. A sonda na imagem congelada não registrou a recusa de emissão do custodiante. A tentativa fica preservada como reprovação. SHA-256 do sumário `269d6c6104095781cf96cac039d188bfc0851054577138ef0c94c447ea3992f6`. Os 22 contêineres pausados foram reativados.

### Coleta curta aprovada com a sonda corrigida

Das 13:13:13 às 13:23:02 UTC de 10 de dezembro de 2026, a repetição rodou offline no mesmo Ubuntu ARM64 do piloto, com Docker 29.1.3, Compose 2.40.3, PostgreSQL 17.7 e os mesmos IDs de imagens. O comando `python3 -B -m bench.pilot run --suite "$RUN/suite" --replay --short-replay --output "$RUN/collect"` saiu com código 0. Passaram os 37 cenários. As duas migrações confirmaram e conciliaram 13 de 13 ordens cada, com 77 intervalos pareados por migração e zero skips nos relatórios financeiros. A verificação conferiu os 434 hashes do sumário. SHA-256 de `summary.json` `51675c624e078c26e3ec11dc2319faa281cda19e3286e5c1c1450bab27baeab9`.

A coleta partiu de um clone limpo de `f92c270` e aplicou o mesmo patch de nove arquivos da matriz. O teste usou uma cópia dos manifestos congelados, com os 37 arquivos de cenário idênticos byte a byte e apenas o fingerprint da instrumentação atualizado no `suite.json`. SHA-256 desse conjunto `50548090636996f31884ad8d0e023c4c0480bafb0c759295ecdb8ff3dcd09d70`. Para usar as imagens congeladas, a execução acrescentou ao Compose financeiro um arquivo que monta `tests/platform/matrix_peer.py` e `tests/platform/interrupted_response.py` como somente leitura nos caminhos correspondentes em `/repo` nos serviços `platform`, `custodian` e `administrator`. O runner verificou o patch, a revisão e a interface externa desligada antes e depois. Os resultados medem a reprodução curta do roteiro, com uma repetição por cenário.

O encerramento encontrou um contêiner que já estava despausado. A inspeção independente confirmou os 22 contêineres de outros projetos em estado `running` e zero pausados.
