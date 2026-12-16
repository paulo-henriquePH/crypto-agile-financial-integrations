# ADR 0007 — Conferir carga sustentada na abertura da contingência

**Status:** decisão operacional para o ensaio curto; não se aplica a tempos nativos. **Data:** 2026-12-16.

Na abertura da contingência, dois instantâneos do Windows podem divergir sem mostrar se houve disputa sustentada por CPU. A janela das 11h de 16/12, por exemplo, foi bloqueada com leituras de 33% e 12%. A decisão anterior e seus registros continuam inválidos para autorizar uma rodada.

Para novas aberturas, mantenha o teto Windows de 25% e avalie seis intervalos consecutivos de 5 s, a partir do delta do contador cumulativo de CPU agregada, sem descartar ou escolher intervalos. Cada intervalo deve ficar abaixo ou igual ao teto; registre os valores e horários. O resultado não comprova exclusividade: preserve confirmação humana vigente, verificação de tarefas concorrentes, disco, memória, carga WSL, daemon sem outros contêineres, relógios, acesso, espaço e prontidão. Não inicie se houver tarefa concorrente conhecida, mesmo com CPU baixa.

Isso muda a observação externa de carga para o ensaio funcional, não o protocolo de coleta, a taxa de chegada, o ambiente aprovado ou as validações do runner. Não use tempos WSL2 como medições nativas. Não repita a abertura só para selecionar uma amostra favorável.
