# Verificação da referência de migração

Na raiz, prepare a [imagem `cafi-transport:s2-03`](../../spikes/s2-03/README.md) e use Docker Linux `amd64`, Compose v2.24.4+ (`!override`), Git e Python 3.10+. Use um checkout confiável e não execute outro verificador Compose em paralelo. O build do par independente instala apenas wheels fixados por versão e hash. Os serviços financeiros não instalam JWCrypto, SignXML nem `cryptography`.

```powershell
$out = "$env:LOCALAPPDATA\Temp\opencode"
Invoke-WebRequest -UseBasicParsing https://www.rfc-editor.org/rfc/rfc9964.txt -OutFile "$out\cafi-rfc9964.txt"
py -B scripts/verify-migration/verify.py --rfc9964 "$out\cafi-rfc9964.txt" --report "$out\cafi-migration-v2.json"
```

Em Linux, use `python3` e substitua os caminhos por um diretório temporário privado fora do checkout. O RFC é conteúdo público e tem SHA-256 conferido pelo verificador. O runner usa projetos e volumes efêmeros separados, sem portas publicadas. Cada execução aplica as migrações históricas ainda sem mensagens e provisiona chaves sintéticas novas. Os relatórios registram revisão, versões, resultados, bytes de corpos HTTP e controles; não gravam privadas, certificados, mensagens integrais ou conteúdo de negócio. A boleta é idêntica nas quatro células e esse fato é conferido na base de cada participante.

Por padrão, executa `v1-classic`, `v2-classic`, `v2-ml65` e `v2-dual`, mais OpenAPI, WSDL local e o vetor da RFC 9964. É possível passar um subconjunto de nomes como argumentos posicionais para diagnóstico; isso **não** substitui a matriz completa. `v1-classic` compara o caminho histórico com v2; os dois casos pós-quânticos mudam só o regime REST e conservam SOAP clássico. Os worker e os serviços reais efetuam o fluxo e verificam respostas. JWCrypto e SignXML, no papel dos pares de teste, cruzam assinatura/verificação com o conector nos caminhos descritos nos [vetores](../../contracts/vectors/v2/). `--report` só gera resumo de sucesso se todas as células selecionadas terminarem; em falha, o comando sai com código não zero. Não use `PYTHONOPTIMIZE`. As medidas de volume não incluem cabeçalhos HTTP, tráfego TLS nem tempos.

Para regressão histórica:

```powershell
powershell -NoProfile -File scripts/verify-sprint1/verify.ps1
py -B scripts/verify-sprint2/verify.py --report "$out\cafi-migration-s2.json"
```

As duas regressões não substituem a verificação v2. Não use o runner para afirmar interoperabilidade de WS-SecurityPolicy ou tokens X.509, que o perfil não usa. A sondagem SOAP PQ exige uma rejeição pelo identificador exato do draft; se a biblioteca vier a reconhecê-lo, o runner falha para que o gate seja reavaliado, não aprova suporte automaticamente.
