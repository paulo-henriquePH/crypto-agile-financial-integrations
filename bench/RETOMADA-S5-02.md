# S5-02 — Preparação offline e registro para revisão

Consulte este guia em `develop` e use um checkout separado e limpo de
`d2940b2d6e0f956ad5fd8a2c56f55465b2e6aa9a` para preparar o rascunho e
executar o ensaio. Leia o [roteiro de coleta](COLETA-FINAL.md) nesse
checkout. A S5-15 já foi aprovada e a S5-02 permanece aberta.

O bloco abaixo prepara os arquivos offline no Ubuntu WSL2 autorizado.
Execute-o na raiz do checkout fixado. Use a conta e as permissões
existentes de `%LOCALAPPDATA%\CAFI`. Se a pasta estiver indisponível,
solicite acesso privado à estação.

```bash
(
  set -euo pipefail
  umask 077

  preparar_s502() {
    local P A D revisao checkout
    P="$1"
    revisao=d2940b2d6e0f956ad5fd8a2c56f55465b2e6aa9a
    checkout="$(git rev-parse --show-toplevel)"
    if [[ "$(pwd -P)" != "$checkout" || "$(git rev-parse HEAD)" != "$revisao" ]]; then
      printf '%s\n' 'Abra a raiz do checkout no commit d2940b2.' >&2
      return 2
    fi
    if [[ -n "$(git --no-optional-locks status --porcelain=v1 --untracked-files=all)" ]]; then
      printf '%s\n' 'O checkout tem alterações. Use uma cópia limpa.' >&2
      return 2
    fi
    if [[ -e .env || -L .env ]]; then
      printf '%s\n' 'Há um .env local. Use um checkout limpo para o ensaio.' >&2
      return 2
    fi
    if [[ ! -d "$P/S5-02" || "$(cd "$P/S5-02" && pwd -P)" != "$P/S5-02" ||
          "$P/" == "$checkout/"* ]]; then
      printf '%s\n' 'O diretório privado CAFI/S5-02 precisa existir fora do checkout e sem links.' >&2
      return 2
    fi

    A="$(mktemp -d "$P/S5-02/retomada-d2940b2.XXXXXXXX")"
    printf 'Diretório novo para rascunho, validação e log: %s\n' "$A"
    python3 -B -m bench.final prepare --private-root "$P" --output "$A/draft.json" \
      --seed 408 --order-seed 409 --rate 8 --timeout 10 --drain 20
    D="$(sha256sum "$A/draft.json" | cut -d ' ' -f 1)"
    printf '%s\n' "$D" > "$A/draft.sha256"
    python3 -B -m bench.final validate-final --private-root "$P" \
      --draft "$A/draft.json" --draft-sha256 "$D" | tee "$A/validate-final.json"
    python3 -B -m unittest bench.test_final bench.test_final_campaign bench.test_final_idle \
      -v 2>&1 | tee "$A/unittest.log"
    printf 'P=%q\nA=%q\nD=%q\n' "$P" "$A" "$D"
  }

  if [[ "$(uname -s)" != Linux || "$(uname -m)" != x86_64 ||
        "${OSTYPE:-}" != linux* || "$(uname -r | tr '[:upper:]' '[:lower:]')" != *microsoft-standard-wsl2* ]]; then
    printf '%s\n' 'Execute este bloco no Ubuntu WSL2 x86_64 autorizado.' >&2
    exit 2
  fi
  LOCAL_WIN="$(powershell.exe -NoProfile -NonInteractive -Command '$env:LOCALAPPDATA' | tr -d '\r')"
  [[ -n "$LOCAL_WIN" ]]
  preparar_s502 "$(wslpath -u "$LOCAL_WIN")/CAFI"
)
```

Guarde as três linhas finais na nota privada da execução. Use o mesmo `A`
no PowerShell para os artefatos novos e nos comandos WSL2 do roteiro.
No WSL2, `wslpath -w "$A"` mostra o caminho correspondente para o PowerShell.
Combine a revisão das imagens durante a preparação offline. Reserve o
host para cada build e ensaio.

## Registro privado para o revisor

**Imagens.** Referencie o parecer original S5-01, o diretório do lote,
`inputs.json`, `image-candidate.json`, os recibos e os cinco IDs atuais no
daemon. Peça a conferência das fontes e a emissão de `image-review.json`
pelo revisor, conforme o esquema do roteiro.

Depois de recuperar o selo de continuidade com `recover`, envie ao
revisor pelo canal privado:

> S5-02, continuidade `binding` no WSL2.
>
> - Revisão do runner
> - SHA-256 do rascunho
> - `runId` e `terminalSHA256`
> - Referências privadas ao manifesto, selo e trilhas indexadas
> - Qualificação e adendo de imagens usados
> - Resultado da recuperação e código de saída
>
> Confira a prontidão, as 13 ordens, a conciliação, os mecanismos bilaterais,
> TCP/TLS, a conexão persistente, os recursos e a contraprova. Devolva seu
> parecer vinculado ao terminalSHA256.

Só preencha o hash que libera C1 v1→v2 depois de receber o aceite
independente referente à mesma tentativa. Para a revisão de bytes, acrescente
o selo aceito do binding, o novo selo e a referência à análise reproduzida.

## Ponto de parada

Retome na revisão de imagens e qualificação. O bloco pode adiantar a
preparação mesmo que o parecer e a janela de uso exclusivo ainda estejam
pendentes. Ele não preenche atestados nem usa o daemon Docker.
