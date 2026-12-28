"""AION Recovery Vault: bounded local checkpoint, verification and recovery."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
from contextlib import contextmanager
from pathlib import Path

__version__ = "0.3.0"
MAX_FILE = 4 * 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024
MAX_MANIFEST = 128 * 1024
MAX_FILES = 200
COMPLETE = ".aion-restore-complete"
COMPONENT = re.compile(r"[A-Za-z0-9_. -]{1,120}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
BYTE_SCHEMA = "aion-checkpoint/1"
MODE_SCHEMA = "aion-checkpoint/2"


class RecoveryError(ValueError):
    """Bounded status, without exposing file contents or absolute paths."""


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def parts(name):
    if not isinstance(name, str) or not 1 <= len(name) <= 512 or name.startswith("/"):
        raise RecoveryError("invalid-path")
    values = name.split("/")
    if any(not COMPONENT.fullmatch(x) or x in (".", "..", "") or x.casefold() == COMPLETE.casefold()
           or x.endswith((" ", ".")) for x in values):
        raise RecoveryError("invalid-path")
    return values


def names_valid(names):
    if not isinstance(names, (tuple, list)) or not 1 <= len(names) <= MAX_FILES:
        raise RecoveryError("invalid-file-count")
    files = set()
    directories = {}
    for name in names:
        p = parts(name)
        folded = name.casefold()
        if folded in files:
            raise RecoveryError("duplicate-or-case-conflict")
        files.add(folded)
        for i in range(1, len(p)):
            original = "/".join(p[:i])
            key = original.casefold()
            if key in directories and directories[key] != original:
                raise RecoveryError("directory-case-conflict")
            directories[key] = original
    if files.intersection(directories):
        raise RecoveryError("file-directory-conflict")


def flags():
    if (not all(hasattr(os, value) for value in ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK"))
            or os.open not in os.supports_dir_fd):
        raise RecoveryError("secure-open-unsupported")
    return os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


def _dir_flags():
    return flags() | os.O_DIRECTORY


def _write_support():
    _dir_flags()
    if (not all(f in os.supports_dir_fd for f in (os.mkdir, os.stat, os.unlink))
            or os.stat not in os.supports_follow_symlinks or not hasattr(os, "fchmod")):
        raise RecoveryError("secure-write-unsupported")


def stamp(info):
    return (info.st_ino, info.st_dev, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_mode, info.st_nlink)


def _identity(info):
    return info.st_dev, info.st_ino


@contextmanager
def _opened_directory(path):
    fd = None
    try:
        fd = os.open(path, _dir_flags())
    except FileNotFoundError as exc:
        raise RecoveryError("missing-input") from exc
    except OSError as exc:
        raise RecoveryError("unsafe-or-unreadable-input") from exc
    try:
        yield fd
    finally:
        os.close(fd)


def _child_directory(parent, name, device):
    child = os.open(name, _dir_flags(), dir_fd=parent)
    try:
        if os.fstat(child).st_dev != device:
            raise RecoveryError("cross-device-path")
        return child
    except BaseException:
        os.close(child)
        raise


def _read_relative_fd(root, name, limit=MAX_FILE, *, with_mode=False):
    p = parts(name)
    if type(limit) is not int or not 0 <= limit <= MAX_FILE:
        raise RecoveryError("invalid-limit")
    mode = flags()
    parent = descriptor = None
    try:
        parent = os.dup(root)
        device = os.fstat(parent).st_dev
        for item in p[:-1]:
            child = _child_directory(parent, item, device)
            os.close(parent)
            parent = child
        descriptor = os.open(p[-1], mode, dir_fd=parent)
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_dev != device:
            raise RecoveryError("unsafe-input")
        if before.st_size > limit:
            raise RecoveryError("input-budget-exceeded")
        with os.fdopen(descriptor, "rb") as handle:
            descriptor = None
            raw = handle.read(limit + 1)
            after = os.fstat(handle.fileno())
        if len(raw) > limit:
            raise RecoveryError("input-budget-exceeded")
        if stamp(before) != stamp(after) or len(raw) != before.st_size:
            raise RecoveryError("input-changed")
        if with_mode:
            return raw, bool(before.st_mode & stat.S_IXUSR)
        return raw
    except FileNotFoundError as exc:
        raise RecoveryError("missing-input") from exc
    except OSError as exc:
        raise RecoveryError("unsafe-or-unreadable-input") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if parent is not None:
            os.close(parent)


def read_relative(root, name, limit=MAX_FILE):
    """Read a bounded regular file relative to an explicitly selected root."""
    with _opened_directory(root) as fd:
        return _read_relative_fd(fd, name, limit)


def unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise RecoveryError("duplicate-json-key")
        value[key] = item
    return value


def parse_manifest(raw):
    if not isinstance(raw, bytes) or len(raw) > MAX_MANIFEST:
        raise RecoveryError("manifest-budget-exceeded")
    try:
        manifest = json.loads(raw, object_pairs_hook=unique)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise RecoveryError("invalid-manifest-json") from exc
    if (not isinstance(manifest, dict) or set(manifest) != {"schema", "files"}
            or manifest["schema"] not in (BYTE_SCHEMA, MODE_SCHEMA)):
        raise RecoveryError("invalid-manifest")
    rows = manifest["files"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_FILES:
        raise RecoveryError("invalid-file-count")
    total = 0
    sizes = {}
    names = []
    fields = {"path", "size", "sha256"}
    if manifest["schema"] == MODE_SCHEMA:
        fields = fields | {"owner_executable"}
    for row in rows:
        if not isinstance(row, dict) or set(row) != fields:
            raise RecoveryError("invalid-file-entry")
        if type(row["size"]) is not int or not 0 <= row["size"] <= MAX_FILE:
            raise RecoveryError("invalid-size")
        if not isinstance(row["sha256"], str) or SHA.fullmatch(row["sha256"]) is None:
            raise RecoveryError("invalid-digest")
        if manifest["schema"] == MODE_SCHEMA and type(row["owner_executable"]) is not bool:
            raise RecoveryError("invalid-executable-flag")
        names.append(row["path"])
        total += row["size"]
        if total > MAX_TOTAL or sizes.setdefault(row["sha256"], row["size"]) != row["size"]:
            raise RecoveryError("manifest-budget-or-size-conflict")
    names_valid(names)
    return manifest


def _refuse_overlap(source, parent):
    """Compare directory identities while walking destination-parent ancestors."""
    wanted = _identity(os.fstat(source))
    current = os.dup(parent)
    try:
        for _ in range(1024):
            ident = _identity(os.fstat(current))
            if ident == wanted:
                raise RecoveryError("destination-overlaps-input")
            upper = os.open("..", _dir_flags(), dir_fd=current)
            try:
                if _identity(os.fstat(upper)) == ident:
                    os.close(upper)
                    return
            except BaseException:
                os.close(upper)
                raise
            else:
                os.close(current)
                current = upper
        raise RecoveryError("destination-ancestry-unverified")
    finally:
        os.close(current)


@contextmanager
def _new_root(path, source):
    """Exclusively create a new destination; hold its directory descriptor."""
    _write_support()
    p = Path(path)
    if not p.name or p.name in (".", ".."):
        raise RecoveryError("destination-not-new-or-unavailable")
    parent = root = None
    created = False
    try:
        # The caller explicitly selects a trusted parent; canonicalize it so
        # standard aliases such as /tmp on macOS remain supported.
        try:
            trusted_parent = p.parent.resolve(strict=True)
        except RuntimeError as exc:
            raise RecoveryError("destination-not-new-or-unavailable") from exc
        parent = os.open(trusted_parent, _dir_flags())
        _refuse_overlap(source, parent)
        os.mkdir(p.name, mode=0o700, dir_fd=parent)
        created = True
        root = _child_directory(parent, p.name, os.fstat(parent).st_dev)
        # Persist the new root's metadata and entry in its parent before output.
        os.fsync(root)
        os.fsync(parent)
        yield root, parent, p.name
    except OSError as exc:
        reason = "destination-write-failed-incomplete" if created else "destination-not-new-or-unavailable"
        raise RecoveryError(reason) from exc
    finally:
        if root is not None:
            os.close(root)
        if parent is not None:
            os.close(parent)


def _remove_own_commit(parent, name, ident):
    """Best effort: remove only our own completion indicator, never the tree."""
    if ident is None:
        return
    try:
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if _identity(info) == ident and stat.S_ISREG(info.st_mode):
            os.unlink(name, dir_fd=parent)
            os.fsync(parent)
    except OSError:
        # An I/O failure may prevent marker removal. Caller must treat any
        # unsuccessful operation as incomplete even if a marker is present.
        pass


def _persist_file(parent, name, data, *, executable=False, commit=False):
    fd = None
    ident = None
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o700 if executable else 0o600, dir_fd=parent)
        ident = _identity(os.fstat(fd))
        # Explicitly authorized owner execute only; never restore other mode bits.
        if executable:
            os.fchmod(fd, 0o700)
        with os.fdopen(fd, "wb") as handle:
            fd = None
            if handle.write(data) != len(data):
                raise OSError("short write")
            handle.flush()
            os.fsync(handle.fileno())
        os.fsync(parent)
        return ident
    except OSError as exc:
        if commit:
            _remove_own_commit(parent, name, ident)
        raise RecoveryError("destination-write-failed-incomplete") from exc
    finally:
        if fd is not None:
            os.close(fd)


def _require_destination_identity(root, parent, name):
    try:
        observed = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISDIR(observed.st_mode) or _identity(observed) != _identity(os.fstat(root)):
            raise RecoveryError("destination-replaced-incomplete")
    except OSError as exc:
        raise RecoveryError("destination-replaced-incomplete") from exc


def _commit_indicator(root, parent, name, indicator, data):
    _require_destination_identity(root, parent, name)
    ident = _persist_file(root, indicator, data, commit=True)
    try:
        _require_destination_identity(root, parent, name)
    except RecoveryError:
        _remove_own_commit(root, indicator, ident)
        raise


def _write_new_fd(root, name, data, *, executable=False):
    p = parts(name)
    directory = None
    try:
        directory = os.dup(root)
        device = os.fstat(directory).st_dev
        for item in p[:-1]:
            created = False
            try:
                os.mkdir(item, mode=0o700, dir_fd=directory)
                created = True
            except FileExistsError:
                pass
            child = _child_directory(directory, item, device)
            try:
                if created:
                    os.fsync(child)
                    os.fsync(directory)
            except BaseException:
                os.close(child)
                raise
            os.close(directory)
            directory = child
        _persist_file(directory, p[-1], data, executable=executable)
    except OSError as exc:
        raise RecoveryError("destination-write-failed-incomplete") from exc
    finally:
        if directory is not None:
            os.close(directory)


def snapshot(source, names, destination, *, record_executable=False):
    names_valid(names)
    if type(record_executable) is not bool:
        raise RecoveryError("invalid-executable-option")
    rows = []
    blobs = {}
    remaining = MAX_TOTAL
    # A single directory descriptor is retained for the selected root.
    with _opened_directory(source) as source_fd:
        for name in names:
            data, owner_executable = _read_relative_fd(source_fd, name, min(MAX_FILE, remaining),
                                                       with_mode=True)
            remaining -= len(data)
            key = digest(data)
            row = {"path": name, "size": len(data), "sha256": key}
            if record_executable:
                row["owner_executable"] = owner_executable
            rows.append(row)
            blobs.setdefault(key, data)
        manifest = canonical({"schema": MODE_SCHEMA if record_executable else BYTE_SCHEMA,
                              "files": rows})
        parse_manifest(manifest)
        with _new_root(destination, source_fd) as (root, parent, name):
            for key, data in sorted(blobs.items()):
                _write_new_fd(root, "blobs/" + key, data)
            # Commit indicator is written last and synced; cleanup only its own entry on failure.
            _commit_indicator(root, parent, name, "manifest.json", manifest)
    return {"schema": "aion-result/1", "status": "checkpoint-created", "files": len(rows),
            "unique_blobs": len(blobs), "total_bytes": MAX_TOTAL - remaining,
            "manifest_sha256": digest(manifest)}


def _validate_anchor(expected, require):
    if type(require) is not bool:
        raise RecoveryError("invalid-anchor-option")
    if expected is not None and (not isinstance(expected, str) or SHA.fullmatch(expected) is None):
        raise RecoveryError("invalid-expected-manifest-digest")
    if require and expected is None:
        raise RecoveryError("trusted-manifest-digest-required")


def _verified_checkpoint_fd(root, expected):
    raw = _read_relative_fd(root, "manifest.json", MAX_MANIFEST)
    manifest_hash = digest(raw)
    if expected is not None and not hmac.compare_digest(manifest_hash, expected):
        raise RecoveryError("manifest-digest-mismatch")
    manifest = parse_manifest(raw)
    blobs = {}
    for row in manifest["files"]:
        key = row["sha256"]
        if key not in blobs:
            data = _read_relative_fd(root, "blobs/" + key, row["size"])
            if len(data) != row["size"] or digest(data) != key:
                raise RecoveryError("blob-integrity-failed")
            blobs[key] = data
        elif len(blobs[key]) != row["size"]:
            raise RecoveryError("blob-integrity-failed")
    return manifest, blobs, manifest_hash


def verified_checkpoint(checkpoint, *, expected_manifest_sha256=None, require_trusted_anchor=False):
    _validate_anchor(expected_manifest_sha256, require_trusted_anchor)
    with _opened_directory(checkpoint) as root:
        return _verified_checkpoint_fd(root, expected_manifest_sha256)


def _integrity_scope(expected):
    return "trusted-manifest-digest-matched" if expected is not None else "internal-consistency-only"


def verify(checkpoint, *, expected_manifest_sha256=None, require_trusted_anchor=False):
    manifest, blobs, manifest_hash = verified_checkpoint(checkpoint,
        expected_manifest_sha256=expected_manifest_sha256, require_trusted_anchor=require_trusted_anchor)
    return {"schema": "aion-result/1", "status": "verified", "files": len(manifest["files"]),
            "unique_blobs": len(blobs), "manifest_sha256": manifest_hash,
            "trusted_digest_checked": expected_manifest_sha256 is not None,
            "integrity_scope": _integrity_scope(expected_manifest_sha256),
            "notice": "Trust depends on a separately protected expected manifest hash; no signature."}


def restore(checkpoint, destination, *, expected_manifest_sha256=None,
            require_trusted_anchor=False, restore_executable=False):
    if type(restore_executable) is not bool:
        raise RecoveryError("invalid-executable-option")
    _validate_anchor(expected_manifest_sha256, require_trusted_anchor)
    if restore_executable and expected_manifest_sha256 is None:
        raise RecoveryError("trusted-manifest-digest-required")
    # Pin input and output roots throughout verification and writes.
    with _opened_directory(checkpoint) as source_fd:
        manifest, blobs, manifest_hash = _verified_checkpoint_fd(source_fd, expected_manifest_sha256)
        if restore_executable and manifest["schema"] != MODE_SCHEMA:
            raise RecoveryError("executable-metadata-unavailable")
        with _new_root(destination, source_fd) as (root, parent, name):
            for row in manifest["files"]:
                _write_new_fd(root, row["path"], blobs[row["sha256"]],
                              executable=restore_executable and row.get("owner_executable", False))
            _commit_indicator(root, parent, name, COMPLETE, (manifest_hash + "\n").encode("ascii"))
    return {"schema": "aion-result/1", "status": "restored-to-new-directory",
            "files": len(manifest["files"]), "unique_blobs": len(blobs),
            "manifest_sha256": manifest_hash, "trusted_digest_checked": expected_manifest_sha256 is not None,
            "integrity_scope": _integrity_scope(expected_manifest_sha256),
            "executable_metadata_applied": restore_executable}
# proof
