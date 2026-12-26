# SIGKILL interruption validation

## Scope & reproducibility

Validated on the public AION v0.3.0 source (commit `ef56f2d1be6facd712c401152b5ee28ee6f94ffe`) plus the test harness in `tests/test_process_interruption.py`. This is a reproducible synthetic process-termination test, not an external maintainer review or a power-loss certification.

Run on supported POSIX Python 3.10+:

```sh
python3 -B -m unittest discover -s tests -p test_process_interruption.py -v
python3 -B -m unittest discover -s tests -q
python3 -B benchmarks/contracts.py
```

The harness runs the public CLI in an isolated child process with deterministic instrumentation at five real write boundaries. Only that child signals itself with SIGKILL. Every case uses a fresh temporary directory, three synthetic source files (two duplicate payloads), and an independently retained trusted digest from a completed synthetic checkpoint. The child must exit due to SIGKILL, report the intended injection boundary via stderr, and return no CLI success output. Each interrupted operation is treated as unsuccessful; the test verifies the on-disk outcome and retries into a **new** destination, never reuses, deletes, or overwrites an incomplete destination.

## Measured results

- Environment: Python 3.12.16, Linux x86_64, kernel 6.18.64, process-isolated cloud executor.
- 10 controlled SIGKILL cases: five snapshot and five restore interruptions. All ten matched the expected outcome.
- 10/10 interrupted destinations refused reuse, byte-for-byte unchanged.
- All 10/10 clean retries into fresh destinations recovered successfully and verified 30/30 files byte-for-byte against the fixture.
- 10/10 preserved source files and the previously trusted checkpoint.
- 4/4 checkpoints interrupted before a completed indicator were refused by anchored verification; 4/4 attempted restores refused before creating a destination.
- 1/1 snapshot killed after indicator sync retained a fully readable matching anchored checkpoint, but the original operation never reported success.
- 2/2 new unittest methods passed (10 subtests); the full regression suite passed 45 tests. The existing 32-case frozen contract benchmark still passed, including 128 byte-identical recovered files, 32 corruption refusals and 32 existing-destination refusals.

| Interruption boundary | Snapshot indicator | Anchored verification | Restore indicator |
| --- | --- | --- | --- |
| Before first payload write | Absent | Refused | Absent |
| After first payload write | Absent | Refused | Absent |
| Before indicator creation | Absent | Refused | Absent |
| Immediately after exclusive indicator creation, before any bytes | Empty | Refused | Empty |
| After indicator sync, before success return | Complete | Matched trusted digest | Complete |

**Critical conclusion:** marker presence does not prove successful completion. Even a syntactically correct, fully synced indicator may survive a killed process that never returns success. In the last case, byte integrity can be checked separately, but AION's documented policy still requires successful restore status, independent byte validation, and the matching separately trusted manifest/marker before application use. Use a fresh destination for a clean retry.

## Limitations

These tests terminate processes, not the kernel, host or storage device. They do not prove persistence through sudden power loss, I/O reordering, filesystem journal recovery, or live database consistency; they do not certify every interruption timing, concurrent writer, filesystem, or operating system. The fixture is limited and synthetic. macOS validation has not been performed for these new cases. No real checkpoints, private user data or production paths were used.

## Português

Foram realizados dez testes de encerramento abrupto real do processo (SIGKILL), cinco em checkpoint e cinco em restauração, em laboratório Linux isolado. Todos tiveram o comportamento esperado, recusaram reutilização do destino interrompido e permitiram nova restauração em pasta inédita (30/30 arquivos copiados exatamente). O conjunto agora contém 45 testes unitários aprovados.

A lição mais importante é que a presença do marcador não comprova o sucesso de uma operação. O marcador pode permanecer vazio ou completo após a interrupção. Os quatro checkpoints interrompidos antes da conclusão do indicador foram recusados pela verificação com âncora; o último apresentou bytes íntegros, mas não retornou sucesso. Não reutilizar destinos incompletos. Estes testes não simulam falta de energia, perda do sistema operacional ou falhas físicas de armazenamento. A validação macOS dos novos casos continua pendente.

## Subsequent individual CI / CI individual posterior

After the original Linux experiment, [GitHub Actions run 51205770828](https://github.com/engel214/aion-recovery-vault/actions/runs/51205770828) passed the unit suite, frozen benchmark and version checks on Ubuntu (Python 3.10 and 3.12) and macOS (Python 3.12) for the original PR #4 revision `07e67efd5269f9ddba6c9949eb4a2ff6d90b738e`. This resolves the individual macOS CI evidence gap, not the limits of the original experiment or the need to validate a combined candidate.
