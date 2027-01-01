# AION Recovery Vault

![AION. Recovery Vault. Verify a checkpoint. Restore to a new directory. Three separate layers, with a gold upper layer, represent checkpoints and recovery.](docs/banner.svg)

[Visual identity / Identidade visual](docs/BRAND.md)

**Local checkpoints you can verify before restoring.** An early standalone tool for explicit, bounded file snapshots and safe recovery into a brand-new directory. It never overwrites the selected source or an existing restore destination.

## Features

- Explicit file selection, SHA-256 content addressed blobs, deduplication within one checkpoint.
- Verify all required payloads before writing recovery outputs; refuse changed, missing or malformed data.
- Restrictive local permissions, secure relative path traversal on supported POSIX systems, no symlinks, hardlinks or special files.
- Restore only into a new directory; the private completion marker signals completion, not application-level consistency.
- Python 3.10+, zero runtime packages, no network, shells, privilege escalation or automatic production restore.

## Quick start

On macOS or Linux with Python 3.10+, no package installation is needed:

```sh
git clone https://github.com/engel214/aion-recovery-vault.git
cd aion-recovery-vault
python3 -B -m aion_vault snapshot --source examples --file demo.txt --destination /tmp/aion-demo-new
python3 -B -m aion_vault verify --checkpoint /tmp/aion-demo-new
python3 -B -m aion_vault restore --checkpoint /tmp/aion-demo-new --destination /tmp/aion-recovered-new
python3 -B -m unittest discover -s tests -v
python3 -B benchmarks/contracts.py
```

Both destination directories must not already exist. Choose a trusted parent directory and protect the resulting checkpoint. Real checkpoints store file contents, names and hashes; **never upload them publicly**. This edition provides filesystem permissions, not encryption. Keep a previously trusted manifest hash separately.

## Evidence

20 initial local regression tests and 32 controlled synthetic recovery cases: 128 recovered files matched source bytes, every altered checkpoint was refused before creating a restore destination, and every existing restore directory was refused. See [benchmark](benchmarks/contract-result.json) and [security model](SECURITY.md). This is not a backup replacement, full disaster recovery guarantee, or database-consistency test.

## Português

Ferramenta local de checkpoints explícitos e recuperação verificada em uma nova pasta. Não modifica o original, não substitui destinos existentes e recusa um checkpoint com dados alterados ou ausentes. Não é um backup completo; não fornece criptografia ou consistência de banco de dados em uso.


## v0.2.0
[Optional independently trusted manifest digest](docs/MANIFEST-ANCHOR.md), checked before restore; 26 tests. The expected digest must be stored separately and protected; it is not encryption or signature. Daily/manual CI verification.

## v0.3.0 — audit hardening

Pinned input and new-output directory descriptors; reject destination overlap by directory identity. Sync newly created directories and their parents, then the completion indicator. If writing or syncing the indicator fails, remove only the entry created by this operation when possible; leave the incomplete tree for inspection. **A failed or interrupted operation is incomplete even if a marker survives.** Verify a trusted manifest digest, require successful restore status, validate restored bytes against the manifest, and check the matching marker before use. No power-loss certification or transaction guarantee.

To require a separately protected SHA-256 digest: `verify --require-trusted-anchor --expect-manifest-sha256 HASH` or the same flags on `restore`. Reports distinguish internal consistency from a matching expected digest. Existing v1 checkpoints and default byte-only snapshots/restores remain compatible. Optional `snapshot --record-executable` creates v2 metadata; only `restore --restore-executable --expect-manifest-sha256 HASH` restores owner executable bits. It never runs files nor restores privileged bits, group/other permissions or ownership. Caller must authorize executable restoration separately.

Read [audit details, tests and limits](docs/AUDIT-0.3.md). The original deterministic synthetic benchmark remains frozen; 43 regression tests cover the original contracts plus injected partial-write/sync failures, root replacement, path overlap and opt-in executable metadata.

**Português:** v0.3 preserva o formato padrão v1, reforça a recuperação com descritores estáveis, sincronização de diretórios, recusa de destinos sobrepostos e limpeza somente do indicador próprio em caso de falha. A presença isolada do marcador não comprova sucesso nem durabilidade contra perda de energia. O modo executável exige metadados v2, autorização explícita e hash confiável.

## Process interruption validation

[Real SIGKILL boundary experiment](docs/PROCESS-INTERRUPTION.md): ten controlled process interruptions on synthetic files validate refusal and fresh retry behavior. These are not power-loss tests, and a surviving marker does not establish successful completion.

## Storage-fault and SQLite consistency validation

[Storage and SQLite experiment](docs/STORAGE-AND-SQLITE.md): 16 one-shot synthetic I/O failures refused; 32/32 files recovered on fresh retries. The SQLite WAL counterexample shows why byte integrity and `integrity_check` alone cannot establish application consistency. SQLite-specific online backup semantics are not an AION runtime feature or a generic live-database guarantee.
