# v0.2.0 — independently trusted manifest digest

AION is **checkpoint creation, integrity verification and recovery into a new directory**; it is neither context optimizer (ERGON) nor advisory text/file gate (CERBERUS). An attacker able to replace a manifest and all of its blobs can produce an internally coherent but different checkpoint. The prior release documented this limitation. v0.2 adds an explicit optional separately trusted digest for both verification and restore, checked against exact manifest bytes before reading blobs or creating a recovery destination.

```sh
python3 -m aion_vault verify --checkpoint /path/to/checkpoint --expect-manifest-sha256 <trusted-64-hex-digest>
python3 -m aion_vault restore --checkpoint /path/to/checkpoint --destination /path/to/new-directory --expect-manifest-sha256 <trusted-64-hex-digest>
```

Keep the digest from confirmed snapshot creation in a separately protected record. It is not a signature, encryption, account identity, or proof of database consistency. A matching hash is meaningful only if the expected hash came from a trusted source. Default calls without it remain backward-compatible, with an explicit `trusted_digest_checked: false` field. A mismatch or invalid expected digest refuses before recovery writes. Six tests include coherent replacement, exact-byte manifest changes, invalid digests, actual CLI refusal and successful check. 26 local tests and the existing 32 synthetic restores, 128 matching files and 32 corruption refusals passed. This is no claim of production disaster recovery.

Future evidence: trusted signatures, quiescent/transactional database export adapters, crash/power-loss testing, and restore drills. Never integrate a public proof of concept into an active private installation without a separate audit and approval.

# Continuous verification

GitHub Actions runs the project's original offline checks on push and pull request, accepts manual dispatch, and additionally schedules execution from the default branch at `33 11 * * *` UTC (approximately 07:33 in Mato Grosso). These checks run on standard public Linux runners, Python 3.10/3.12, with read-only permissions and pinned actions. No automatic publication, privileged tools or private data. No artifact or cache upload. Scheduled workflow runs are separate from the human/agent maintenance review; delayed or disabled schedules must not be mistaken for new passing evidence. GitHub notes schedules may be delayed or disabled after prolonged inactivity: [official workflow guidance](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule).

Release decisions are based on actual CI results and documented, measurable improvements. No artificial activity, invented adoption, or broad novelty claims.
