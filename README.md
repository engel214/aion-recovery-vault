# AION Recovery Vault

![AION | Verify before recovery](docs/banner.svg)

**Local checkpoints you can verify before restoring.** An early standalone tool for explicit, bounded file snapshots and safe recovery into a brand-new directory. It never overwrites the selected source or an existing restore destination.

## Features

- Explicit file selection, SHA-256 content addressed blobs, deduplication within one checkpoint.
- Verify all required payloads before writing recovery outputs; refuse changed, missing or malformed data.
- Restrictive local permissions, secure relative path traversal on supported POSIX systems, no symlinks, hardlinks or special files.
- Restore only into a new directory; the private completion marker signals completion, not application-level consistency.
- Python 3.10+, zero runtime packages, no network, shells, privilege escalation or automatic production restore.

## Quick start

From the repository on a supported local POSIX system:

```sh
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
