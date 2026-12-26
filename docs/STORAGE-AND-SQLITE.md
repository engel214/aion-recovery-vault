# Storage-failure and SQLite consistency validation / Falhas de armazenamento e consistência SQLite

This separate experiment extends v0.3.0 (commit `ef56f2d1be6facd712c401152b5ee28ee6f94ffe`) without modifying the runtime API. It uses standard-library synthetic fixtures only, on Linux in an isolated temporary directory. No real disk, kernel, host, live user database, or loss-of-power event was induced.

## Reproduce

```sh
python3 -B -m unittest discover -s tests -p test_storage_and_sqlite.py -v
python3 -B -m unittest discover -s tests -q
python3 -B benchmarks/contracts.py
```

## 16 storage-fault cases

Eight boundary failures tested for both snapshot and restore: partial write followed by ENOSPC, EIO before a payload write, short payload write, flush ENOSPC, payload file fsync EIO, partial marker write followed by ENOSPC, marker file fsync EIO and marker parent-directory fsync EIO. Wrappers inject one fault during the real write or sync operation. Other writes and syncs use the actual filesystem.

All 16 cases raised the bounded incomplete-destination error. Every completion indicator was absent after the one-shot failure. All 16 partial destinations remained byte-identical after reuse was refused; all 8 failed snapshots were rejected during anchored restore without creating an output. All 16 fresh retries recovered both synthetic files (32/32 files exactly), with the input and earlier trusted checkpoint byte-identical. The previously protected checkpoint remained verifiable.

These are one-shot, software-injected errors, not persistent device failure or filesystem/power-loss certification. Cleanup may itself fail during persistent storage errors, so a surviving marker is insufficient evidence of completion. Require successful operation status and separate trusted-anchor/byte verification, never reuse an interrupted destination.

## Active SQLite: two contrasting cases

A synthetic database in WAL mode contains a checked ledger invariant (debits equal credits). One committed row exists in the main DB, a second committed row exists in WAL, and a third row is uncommitted during the backup.

**Application-consistent export:** a separate reader uses SQLite's own online backup API (`Connection.backup`) to create a database export while the writer holds an uncommitted transaction. The export passes `PRAGMA integrity_check`, has two committed records with balances 125/125, and excludes the uncommitted record. Close the backup destination before taking the AION snapshot, keep the expected manifest digest separately, restore into a new directory, compare exact bytes, and validate restored database semantics before application use.

**Raw live main-file counterexample:** capture only the live database file while committed WAL data exists. The AION restore matches every byte of that input and the independent trusted digest. Even SQLite integrity_check reports OK. Yet the recovered main file contains only the older committed record: the newer committed row is missing. This demonstrates why byte integrity cannot establish live database consistency, and why blindly copying database files, WAL/SHM sidecars independently, or arbitrary application state is unsafe.

## Scope and limits

SQLite-specific backup consistency depends on SQLite's backup API and transactional semantics, not on AION. No guarantee for arbitrary database engines, multi-database transaction snapshots, concurrent writes during arbitrary file collection, physical disk damage, kernel failures, or sudden power loss. This test uses a small fixture within AION file and total-size limits; larger exports must be handled separately, not by silently relaxing limits. Test suite is Linux-verified; macOS CI remains a separate validation.

## Português

16/16 falhas sintéticas de gravação/sincronização produziram falha controlada, sem marcador final; 16/16 destinos parciais recusaram reutilização sem alteração; 32/32 arquivos restaurados em destinos novos e os checkpoints originais preservados. Isso não simula perda de energia nem certifica hardware.

O teste SQLite em WAL mostra que a exportação consistente com a API oficial de backup recupera os dois registros confirmados e exclui a transação não confirmada. Em contraste, copiar apenas o arquivo principal de um banco SQLite ativo produz uma restauração de bytes íntegros e até passa no integrity_check, mas perde um registro confirmado que só estava no WAL. Integridade dos bytes não garante consistência do banco ativo.

## Subsequent individual CI / CI individual posterior

After the original Linux experiment, [GitHub Actions run 51225760623](https://github.com/engel214/aion-recovery-vault/actions/runs/51225760623) passed the unit suite, frozen benchmark and version checks on Ubuntu (Python 3.10 and 3.12) and macOS (Python 3.12) for the original PR #5 revision `003d6b0cfc92d6563bcdb6e7abd64bc8d6488619`. This resolves the individual macOS CI evidence gap but does not certify power loss, physical storage faults, or generic database consistency.
