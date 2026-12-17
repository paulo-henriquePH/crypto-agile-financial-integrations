# S5-02 — Preparação e ensaio curto da ADR 0004

**Rascunho não congelado. Coleta oficial bloqueada. Campanha nativa de tempos incompleta.**
Este roteiro não altera contratos, vetores ou metodologia. O [piloto S4](https://github.com/paulo-henriquePH/crypto-agile-financial-integrations/blob/837d82396ef04fc0b042c979d8d129271ec25ee2/bench/PILOTO.md)
continua histórico; não use suas repetições nem sua grade exploratória como amostras finais.

## Preparar e validar sem Docker

Use uma pasta nova sob `%LOCALAPPDATA%\CAFI`, fora do checkout, com as permissões
existentes. A conta Windows autorizada e a revisão independente na mesma conta
são o acesso declarado; não ampliar ACLs, publicar nem copiar para locais compartilhados.
Em PowerShell, na raiz do checkout:

```powershell
$P = Join-Path $env:LOCALAPPDATA CAFI
$A = Join-Path $P S5-02
New-Item -ItemType Directory -Path $A
py -B -m bench.final prepare --private-root $P --output "$A\draft.json" --seed 408 --order-seed 409 --rate 8 --timeout 10 --drain 20
$D = (Get-FileHash -Algorithm SHA256 "$A\draft.json").Hash.ToLower()
py -B -m bench.final validate-final --private-root $P --draft "$A\draft.json" --draft-sha256 $D
py -B -m unittest bench.test_final bench.test_final_campaign bench.test_final_idle -v
```

`prepare` grava um rascunho imutável e seu SHA-256. Use rascunho novo para
esta revisão (`cafi-s5-draft/4`). A continuidade tem parâmetros fixos da matriz:
13 ordens a cada 5 s, ativação após 42,5 s, timeout de 12 s, drenagem de 90 s,
sem aquecimento financeiro. A taxa, o timeout e a drenagem acima são
**candidatos não calibrados** e só entram nos planos nativos de `BENCH_ECHO` e
handshake. O aquecimento de primitivas e handshake também não foi validado.
`validate-final` exige a ordem da ADR, células
exatas e agenda íntegra: 45 execuções de migração (585 ordens), 8 medições de
célula e 4 lacunas SOAP declaradas, 160 execuções de `BENCH_ECHO`, e 30
execuções de primitivas/handshake (10 para a série pareada de primitivas e 10
para cada grupo TLS). Verifica também sementes, perfil de rede loopback,
carga fixa, contagem de slots, prazos, aquecimento separado e reinício.
`collect --mode final` sempre sai **2**, antes de ler entradas ou acessar Docker.
Não há `--force`, token, arquivo marcador ou aceitação parcial que libere esse modo.

| Etapa do rascunho | O que esta revisão executa/analisa |
|---|---|
| Continuidade | `collect --mode short --stage continuity` seleciona `binding`. O modelo offline agenda as nove transições × cinco repetições e confere a carga de cada tentativa antes do oráculo. |
| Bytes e compatibilidade | O curto usa `C1-v1-v2`. O modelo offline exige o hash agregado com **todos os 45 selos** aceitos antes de bytes, executa v1 antes de v2, reutiliza a referência C1 v2 para REST e SOAP sem nova amostra, agenda seis comparações novas e quatro diagnósticos SOAP a partir das provas C1/C4. O replay deriva deltas e separa bloqueios de observações. |
| `BENCH_ECHO`, primitivas e handshakes | Somente planejamento e validação offline. Exigem host Linux `amd64` nativo qualificado; não há comandos de execução/análise de tempos nesta revisão. |

`bench.final_campaign.run_next` só tem entrada por I/O injetada em Python,
usada pelo teste `bench.test_final_campaign`. Não há comando para capturar
o modelo com Docker. `analyze --model` e `recover --model` são somente leitura
dos checkpoints do modelo (a saída de análise fica fora da campanha).
Um modelo completo continua marcado como não oficial; suas fixtures não
comprovam prontidão, continuidade real ou desempenho. O curto e o modelo não
aceitam os selos um do outro.

Para conferir **uma captura já existente**, `verify-profile` resolve a célula
do rascunho e aplica o mesmo oráculo à dupla de fontes e aos controles das
direções. Os rótulos capturados não escolhem as exigências. O comando não
coleta, não autentica a origem da captura e não substitui o checkpoint da
série. Exemplo offline, para um artefato privado já disponível:

```sh
python3 -B -m bench.final verify-profile --private-root "$P" \
  --draft "$A/draft.json" --draft-sha256 "$D" --cell REST-C3 \
  --capture "$A/exemplo/REST-C3-raw.json" --capture-sha256 "$H" --run-id "$R"
```

O adaptador de perfis seleciona os verificadores financeiros REST/SOAP
existentes e o capturador pareia ação, operação, status, identidade de
resposta (nos workers), política, mecanismo, TLS e bytes. Essa ligação foi
testada offline. Ainda não há coleta real da matriz completa, e o adaptador
de perfis não é alcançável pela CLI de coleta curta.

## Revalidar as imagens da base S5-15 — preparação, não ensaio

Separe uma pasta nova privada. A revalidação usa somente o commit
`11354fdddd4c2de15db245c73dcf44461006ebb6`, a lista de contexto já revisada
mais a fixture movida, e compara cada entrada à evidência S5-01. O transporte
OCI aprovado é retido como pai pelo digest, pois nenhuma fonte/receita dessa
cadeia mudou; os quatro builds que usam o contexto da raiz são refeitos.
O banco continua pelo pin de PostgreSQL já verificado. Nenhum alias
histórico é insumo. O manifesto registra os pins, recipes derivadas, hash do
tar e dos arquivos e a identidade da base.

Em PowerShell, com o caminho do pacote S5-01 e da sua versão do Docker Desktop:

```powershell
$Old = Join-Path $env:LOCALAPPDATA 'Temp\opencode\s501-build-7790faf0e588'
$Original = Join-Path $P 'S5-01\evidencias\cafi-s5-01-preparacao-local-20261215T135837Z-dee393027bcd4acd93efa36232d5c1af.md'
$Docker = Join-Path $env:LOCALAPPDATA 'Programs\DockerDesktop\resources\bin\docker.exe'
$Images = Join-Path $A 'images-11354fd-lote-novo'
py -B -m bench.final_images --out $Images --previous $Old --s501-preparation $Original --executor 'referencia-do-executor'
# Escolha acima para só preparar. Para build, use OUTRO diretório e lote novos:
py -B -m bench.final_images --out "$Images-build" --previous $Old --s501-preparation $Original --executor 'referencia-do-executor' --docker $Docker --build-batch lote-novo-11354
py -B -m bench.final_images --out "$Images-build" --previous $Old --s501-preparation $Original --verify-only
```

O build só pode ser iniciado sem disputa de recursos, com o daemon local
`linux/amd64` e os pins da preparação. Não altera configuração, não publica
imagens e não inicia Compose. `--verify-only` rederiva os hashes/OCI sem Docker
e **não** aprova. O novo candidato deve conter recibos contemporâneos **pré /
watchdog quando necessário / pós** para cada imagem. Os recibos guardam apenas
horários, ordem, exit e contagens do marcador constante de `docker ps`; não
guardam nomes nem saída bruta. O índice e os hashes dos comandos e recibos
entram no candidato. Um lote sem recibos verificáveis deve ser refeito, não
completado retroativamente. As consultas são pontuais e não provam isolamento
contínuo nem autorizam ensaio. O build aborta se o driver `docker` original,
BuildKit `v0.34.2` ou margem de armazenamento não estiverem disponíveis.

O revisor independente confere também os comandos, logs,
camadas, `.Id` atuais no daemon e o ID do PostgreSQL. Só o revisor então grava
`image-review.json`, adjacente a `inputs.json` e `image-candidate.json`, com:

- `schema`: `cafi-s502-image-review/1`; `result`: `approved` somente após o
  aceite; `reviewer`: referência que não pode ser a do executor.
- `s501ApprovalSHA256`: SHA-256 do parecer original; `imageRevision`:
  commit de imagem; `candidateSHA256` e `inputsSHA256`: hashes dos dois arquivos;
  `idleEvidenceSHA256`: hash do índice de recibos registrado pelo candidato;
  `images`: mapa papel → `.Id`, inclusive `db`.
- `checks`: objeto com `s501ApprovalAndPins`, `exactGitContextAndRecipes`,
  `buildLogsAndNoOtherContainers`, `ociManifestsConfigsAndParentLayers` e
  `localImageIdsAndPinnedPostgres`, cada um `true` somente se conferido.

A aprovação do adendo **não** fecha relógios, espaço, acesso, concorrência,
recursos ou exclusividade do ensaio.

## Ensaio condicional — não é coleta oficial

Somente Docker Desktop + WSL2 `linux/amd64` nesta estação, após a
[S5-01](../docs/SPRINT-5.md#s5-01--reservar-e-qualificar-o-host-nativo).
A reserva de **16 e 17/12/2026, 09–18 BRT** não substitui autorização atual da
coordenação, verificação de exclusividade nem janela de reprodução. Sem os
gates, não iniciar, não sondar o daemon para contornar o bloqueio e não mudar
host. Rodar separadamente em cada etapa; não sobrepor tarefas de verificação ou
preparações na estação.

Antes de cada tentativa, a coordenação revisa: ausência de carga de terceiros na
estação/WSL/daemon; afinidade e memória reservadas; relógios Windows/WSL;
espaço privado para evidências (piso S5-01 de 33 GiB **mais** margem explícita
de sistema/Docker/WSL); privacidade e acesso do revisor. Registre essas
observações em evidência local sanitizada, sem senha, token ou credencial.
Na estação de contingência, execute `bench/windows_short_cpu.ps1` no
PowerShell para registrar seis intervalos consecutivos de CPU Windows.
Não descarte intervalos; a sonda não substitui a confirmação de exclusividade
nem as demais checagens. Ver [ADR 0007](../docs/adr/0007-amostragem-carga-contingencia.md).
Use um `qualification.json` novo, dentro de `S5-02`, com este formato
**(esqueleto inválido para coleta)**:

```json
{
  "schema": "cafi-s5-02-qualification/2",
  "confirmedAt": "AAAA-MM-DDThh:mm:ss-03:00",
  "exclusiveUntil": "AAAA-MM-DDThh:mm:ss-03:00",
  "authorizationRef": "referencia-local-da-confirmacao-explicita",
  "checks": {
    "currentExclusiveAuthorization": false,
    "noConcurrentHostOrGuestLoad": false,
    "windowsAndWslClocksChecked": false,
    "windowsAclAndReviewerAccessChecked": false,
    "dockerAndSystemStorageMarginChecked": false
  },
  "cpus": [],
  "memoryMiBPerContainer": 0,
  "systemMarginGiB": 0,
  "imageRevision": "commit-revisado-que-identifica-as-entradas-das-imagens",
  "images": {
    "platform": "sha256:ID-revisado", "custodian": "sha256:ID-revisado",
    "administrator": "sha256:ID-revisado", "peer": "sha256:ID-revisado", "db": "sha256:ID-revisado"
  },
  "approvalSHA256": "sha256-sem-prefixo-do-parecer-S5-01",
  "imageReview": "S5-02/lote-privado/image-review.json",
  "imageReviewSHA256": "sha256-sem-prefixo-do-adendo-aprovado"
}
```

Use IDs locais `.Id` aprovados, **não** aliases/tag históricos, nem digests do
config OCI no lugar de `.Id`. O parecer deve ser o arquivo no destino privado
`S5-01/evidencias/S5-01-parecer-2026-12-15.md`. O runner confere a evidência
original e o adendo independente vinculado à nova revisão. IDs antigos
não são reaproveitados por igualdade de nomes ou de tags. Registre confirmação há no máximo
10 minutos com pelo menos 30 minutos de janela restante. Informe CPU(s)
reservada(s), 256–2.048 MiB por contêiner, e margem do sistema de no mínimo
5 GiB (aumente conforme avaliação). Os atestados são do operador/revisor,
não uma prova automática de isolamento físico ou ACL. Não os preencha por
antecipação. Pare se algum gate mudar.

Na raiz do mesmo checkout, **dentro do WSL2**, com a CLI local do Docker Desktop
e Compose compatível com `!override`, sem `.env`/overrides de ambiente:

```sh
LOCAL_WIN=$(powershell.exe -NoProfile -NonInteractive -Command '$env:LOCALAPPDATA' | tr -d '\r')
P="$(wslpath -u "$LOCAL_WIN")/CAFI"
A="$P/S5-02"
D=$(sha256sum "$A/draft.json" | cut -d ' ' -f 1)
python3 -B -m bench.final collect --mode short --stage continuity \
  --private-root "$P" --draft "$A/draft.json" --draft-sha256 "$D" \
  --campaign "$A/rehearsal" --qualification "$A/qualification.json"
```

O runner confirma os clocks e o daemon local, imagens `linux/amd64`, recursos,
espaço e `TCP_INFO` via sonda isolada. Usa projetos Compose novos, sem build
ou pull; verifica prontidão, limites e imagens dos serviços ativos e relógio
do PostgreSQL antes de emitir ordens. No banco, o `.Image` do contêiner pode
ser o digest do índice exato fixado, mas a execução só passa com a referência
fixada e o `ImageManifestDescriptor` do próprio contêiner apontando para o
manifesto `linux/amd64` aprovado. O índice sozinho não comprova a variante.
Ver [ADR 0006](../docs/adr/0006-prontidao-postgresql-multiarch.md).
A primeira etapa executa **uma** transição
`binding` no protocolo da matriz, com 13 ordens e verificação de trânsito,
convergência e conciliação nos três bancos. Reaproveita `bench.pilot_financial`
e `matrix.py`. Exige mecanismos nas duas pontas, métricas CPU/memória, BIO TLS
e TCP reais, inclusive reaproveitamento observado com diferenças de contadores
na conexão persistente. A [ADR 0008](../docs/adr/0008-fontes-binding-legado.md)
distingue ECDSA DER em v1 de `r||s` em v2 e preserva a posição observada das
trocas em uma sessão, inclusive quando outra fonte falha.
A contraprova sem grupo observado deve falhar pelo
motivo esperado; não é falha nominal. O supervisor limita a etapa a 20 minutos.
Se o supervisor precisar matar processos locais, containers podem ter ficado
ativos: não retomar, nem reaproveitar projeto, volumes ou operações; o operador
deve confirmar a limpeza apenas daquele projeto antes de uma nova tentativa.
As ofertas e seus desfechos observados são gravados durante a carga curta.
Em falhas tratadas são preservadas também as fatias de banco/logs disponíveis
antes de desmontar. Se houver JSONL malformado, as linhas estruturadas
aproveitáveis ficam no checkpoint, apenas a contagem e o diagnóstico são
gravados para as inválidas, e a tentativa falha. Esses registros não são
amostras de tempo.

Somente depois de revisar e aceitar a primeira etapa, registre uma confirmação
atualizada em outro arquivo de qualificação, sem substituir a referência
anterior. Use o hash terminal retornado pela primeira etapa:

```sh
C='<terminalSHA256 da continuidade aprovada>'
python3 -B -m bench.final collect --mode short --stage bytes \
  --accept-continuity "$C" \
  --private-root "$P" --draft "$A/draft.json" --draft-sha256 "$D" \
  --campaign "$A/rehearsal" --qualification "$A/qualification-bytes.json"
```

Esse recorte usa o verificador de migração para parear pedido/resposta C1
v1/v2, nos mesmos enlaces, ação e boleta, com ECDSA/X25519. Distingue corpo HTTP,
bytes TLS do intervalo (sem handshake) e contadores TCP de cada ponta.
Os signatários esperados de cada direção vêm das identidades sintéticas
provisionadas e fixadas no rascunho, nunca das observações do par. Relatos
parciais de clientes, trabalhadores e listeners são preservados antes de
validar/desmontar, quando a fonte ainda está acessível.
Verifica o recorte clássico das bibliotecas JWCrypto/SignXML e o diagnóstico
SOAP PQ na stack fixada. Não cobre todas as células de S5-06, todos os negativos
ou tempos nativos; `officialCellsCompleted` permanece zero. Em particular, o
ensaio não faz `BENCH_ECHO`, primitivas/handshakes de desempenho, nem autoriza
conclusão sobre DUAL por uma assinatura isolada.

## Recuperar e analisar sem Docker

```sh
R='<runId da tentativa>'
T='<terminalSHA256 da mesma tentativa>'
python3 -B -m bench.final recover --run-id "$R" --terminal-sha256 "$T" \
  --private-root "$P" --draft "$A/draft.json" --draft-sha256 "$D" --campaign "$A/rehearsal"
python3 -B -m bench.final analyze --output "$A/analysis.json" \
  --private-root "$P" --draft "$A/draft.json" --draft-sha256 "$D" --campaign "$A/rehearsal"
```

`<campanha>/<runId>/manifest.json` abre a tentativa. `terminal.json` a sela e
indexa os SHA-256, incluindo manifesto, trilhas financeiras, observações
bilaterais e falhas gravadas. Guarde `runId`, hash terminal e hash do rascunho
fora desse diretório também. `recover` exige o hash terminal esperado;
`analyze` revalida os hashes, não descarta falhas, repete o oráculo de
continuidade e fontes e recalcula os deltas da comparação controlada. Não
soma categorias de atrito sobrepostas nem calcula estatísticas com uma amostra.
Saídas: **0** sucesso no comando (em `analyze`, ensaio completo), **1** etapa
inválida/interrompida ou análise do ensaio incompleto, **2** entrada/gate inválido.
Grave rascunho e análise em arquivos novos, **fora de qualquer diretório de
campanha ou tentativa**, sem links, junctions ou outros aliases. Uma saída de
análise ou preparação nunca integra os arquivos de uma tentativa já selada.

Uma etapa selada que passou não é repetível na mesma campanha; não iniciar
bytes sem aceite explícito do hash de continuidade. Depois de diagnosticar e
aprovar nova tentativa de uma etapa falha, use `--retry <runId anterior>` com
nova qualificação; não se sobrescreve a falha. Se só existir manifesto (p.ex.
queda de energia), preserve toda a pasta. Primeiro confirme que o escritor e
seus processos/contêineres estão parados. Se o lock `.s5-02-collector.lock` ficou
obsoleto, arquive-o fora da campanha **somente** após essa verificação. Depois
use `interrupt --run-id ... --attest-stopped` com os mesmos argumentos de
campanha; só então `--retry`. Um manifesto ou selo truncado exige revisão
manual; nunca reconstruir sucesso por suposição. Mudança de revisão, imagens
ou recursos exige outra campanha, sem misturar as tentativas.

## Pendências antes do congelamento

- Ensaio real e parecer de metodologia: prontidão, relógios, concorrência,
  bytes, TCP_INFO, reaproveitamento, CPU/memória, trilha financeira e limites.
- S5-15 concluída: a entrada é `fixtures/s3-07.json`, usada por
  `bench/test_preparation.py`. O blob Git (`i/lf`) foi preservado
  (SHA-256 `82cad9049f2fe89358da170a4134eeea1ecf7dfaeaca69c295dd8c432c49c1fc`);
  no checkout/export Windows `w/crlf` o SHA-256 é diferente. Gere um rascunho
  novo e uma campanha nova; os selos de revisões anteriores não valem.
- Confirmar taxa/prazos e fontes dos tempos em ambiente nativo, além dos
  controles S5-04 e das aprovações entre séries. Validar o encadeamento da campanha
  completa antes de habilitar coleta oficial. Nenhum resultado do WSL2 pode
  ser apresentado como amostra nativa.
