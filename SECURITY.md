# Security & recovery boundaries

The root, source paths and destination parent are caller-selected trusted local paths. The tool makes bounded byte copies of selected regular single-link files only. It rejects traversal, case collisions, reserved marker names, symlinks, special files and cross-device traversal. POSIX descriptor support is required. It does not preserve ownership, ACL, extended attributes, symbolic links or executable permissions; restores use restrictive 0600/0700 permissions.

No encryption or signatures: unkeyed digests detect corruption relative to the supplied manifest. An attacker able to replace both payloads and manifest may create a different internally consistent checkpoint. Store an authentic manifest hash or signature separately and compare it under your own trusted policy. Never upload real checkpoint directories, manifests or reports containing sensitive data.

Files are read individually and bounded; multiple file reads do not form a transaction. The tool cannot guarantee application-consistent live snapshots, especially database/WAL files. Use official database backup APIs and quiescence before selecting their output. No live production recovery, daemon, pruning, network backup, or autonomous rollback. It verifies all payloads before restoring into an exclusively created directory. Failure can leave an incomplete destination; never assume completion without verification and the marker. Power-loss durability is not certified.

AION stores whole content-addressed blobs within one checkpoint, not cross-checkpoint chunk deduplication. The current limits are 200 files, 4 MiB/file, 32 MiB total and 128 KiB manifest. Existing destinations are always refused. Do not invoke with untrusted path roots, and use proven backup platforms for important data. No guarantee of prevention against a privileged adversary.

Version 0.2.0 can enforce an expected, separately trusted exact manifest hash on verify and restore. Without an expected digest, only internal coherence is checked. Keep real expected digests private as appropriate; the tool does not sign or authenticate them.
