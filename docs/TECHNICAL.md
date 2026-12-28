# Comparison, evaluation and roadmap

| Alternative | Existing strength | AION perspective |
|---|---|---|
| [restic](https://restic.readthedocs.io/en/stable/050_restore.html) | mature repository backup and snapshot recovery | deliberately narrow explicit local new-directory recovery; no encryption or remote repositories |
| [BorgBackup](https://borgbackup.readthedocs.io/en/stable/quickstart.html) | cross-backup deduplication and encrypted archives | whole-file dedup within one bounded checkpoint; no compression or history |
| [SQLite Online Backup](https://sqlite.org/backup.html) | coherent online database copy | AION is not a database backup API; use SQLite's official mechanism before including a finished safe copy |

Documentation comparison, not direct performance competition. No source code from other projects is used. The controlled synthetic benchmark evaluates only the contract described and discloses limits.

## Maintenance plan

Daily checks for legitimate issues and CI; weekly review of genuine defects, recovery semantics, file-system compatibility and safety. Approve release only after test/benchmark pass and review redaction, resource bounds, path handling and no-overwrite invariants. Next research: separately trusted signed manifests, failure/crash tests, transaction-aware database adapters and comparison on a licensed corpus. Never attach real private checkpoints or access production systems in CI.

