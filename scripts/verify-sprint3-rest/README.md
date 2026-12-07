# S3-05 — verificação dos dois enlaces REST

Execute na raiz, em checkout confiável, com Docker Engine Linux `amd64`, Compose,
Git, PowerShell e Python ≥ 3.10. Prepare `cafi-transport:s2-03` conforme
[S2-03](../../spikes/s2-03/README.md). Não rode outro verificador Compose ao
mesmo tempo: as tags locais de imagens são compartilhadas. Use apenas dados
sintéticos e mantenha relatórios fora do checkout.

```powershell
py -B scripts/verify-sprint3-rest/verify.py --report "$env:LOCALAPPDATA\Temp\opencode\cafi-s3-05-rest.json"
```

Sem argumentos posicionais, o comando executa C1–C6 REST, cada qual em projeto
Compose e volumes novos. `CAFI_REQUEST_PROFILE` e `CAFI_RESPONSE_PROFILE` fixam
o perfil nas duas direções de cada enlace no catálogo estático versionado; o
grupo é provisionado antes do handshake. Para diagnóstico isolado, passe `C1`, …, `C6`; uma
execução parcial **não aprova** a task. Requer saída 0, seis células, zero skips.
O runner provisiona os dois enlaces com JWS General JSON, perfil fixo e grupo
TLS fixo, emite pedidos reais para criação/consulta e submissão/consulta e
confronta registros e lançamentos PostgreSQL. O par independente JWCrypto
produz pedidos, verifica retornos e recusa mutações de pedidos, resultados e
ausência assinada. As tentativas negativas não devem criar instruções ou
lançamentos; a alteração de uma resposta capturada é testada **localmente na
fronteira de recepção**, antes de eventual projeção (não há servidor que
emita respostas adulteradas). C1 v1 permanece para reprodução independente.

O script não executa SOAP, não demonstra migração em trânsito, nem mede
desempenho. Para T08 nos três enlaces e ambos os grupos, consultar a prova
[S3-04](../../docs/sprint-3/evidence/s3-04.json); executar as regressões
[Sprint 2](../verify-sprint2/README.md) e
[C1 isolada](../verify-c1/verify.ps1) ao revisar mudanças do código.
