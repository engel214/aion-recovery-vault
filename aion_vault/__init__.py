"""AION Recovery Vault: explicit local checkpoints, verification, recovery into new directories."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
from pathlib import Path

__version__ = "0.2.0"
MAX_FILE = 4 * 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024
MAX_MANIFEST = 128 * 1024
MAX_FILES = 200
COMPLETE = ".aion-restore-complete"
COMPONENT = re.compile(r"[A-Za-z0-9_. -]{1,120}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")

class RecoveryError(ValueError):
    """Bounded status, without exposing file contents or absolute paths."""


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def parts(name):
    if not isinstance(name, str) or not 1 <= len(name) <= 512 or name.startswith("/"):
        raise RecoveryError("invalid-path")
    values = name.split("/")
    if any(not COMPONENT.fullmatch(x) or x in (".", "..", "") or x.casefold() == COMPLETE.casefold()
           or x.endswith((" ", ".")) for x in values):
        raise RecoveryError("invalid-path")
    return values


def names_valid(names):
    if not isinstance(names, (tuple,list)) or not 1 <= len(names) <= MAX_FILES:
        raise RecoveryError("invalid-file-count")
    files = set()
    directories = {}
    for name in names:
        p = parts(name)
        folded = name.casefold()
        if folded in files:
            raise RecoveryError("duplicate-or-case-conflict")
        files.add(folded)
        for i in range(1,len(p)):
            original = "/".join(p[:i])
            key = original.casefold()
            if key in directories and directories[key] != original:
                raise RecoveryError("directory-case-conflict")
            directories[key] = original
    if files.intersection(directories):
        raise RecoveryError("file-directory-conflict")


def flags():
    if not all(hasattr(os, value) for value in ("O_NOFOLLOW","O_DIRECTORY","O_NONBLOCK")) or os.open not in os.supports_dir_fd:
        raise RecoveryError("secure-open-unsupported")
    return os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


def stamp(info):
    return info.st_ino,info.st_dev,info.st_size,info.st_mtime_ns,info.st_ctime_ns


def read_relative(root,name,limit=MAX_FILE):
    p=parts(name)
    if type(limit) is not int or not 0 <= limit <= MAX_FILE:
        raise RecoveryError("invalid-limit")
    mode=flags()
    parent=None
    descriptor=None
    try:
        parent=os.open(root,mode|os.O_DIRECTORY)
        device=os.fstat(parent).st_dev
        for item in p[:-1]:
            child=os.open(item,mode|os.O_DIRECTORY,dir_fd=parent)
            if os.fstat(child).st_dev != device:
                os.close(child)
                raise RecoveryError("cross-device-path")
            os.close(parent)
            parent=child
        descriptor=os.open(p[-1],mode,dir_fd=parent)
        before=os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_dev!=device:
            raise RecoveryError("unsafe-input")
        if before.st_size>limit:
            raise RecoveryError("input-budget-exceeded")
        with os.fdopen(descriptor,"rb") as handle:
            descriptor=None
            raw=handle.read(limit+1)
            after=os.fstat(handle.fileno())
        if len(raw)>limit:
            raise RecoveryError("input-budget-exceeded")
        if stamp(before)!=stamp(after) or len(raw)!=before.st_size:
            raise RecoveryError("input-changed")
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


def unique(pairs):
    value={}
    for key,item in pairs:
        if key in value:
            raise RecoveryError("duplicate-json-key")
        value[key]=item
    return value


def parse_manifest(raw):
    if not isinstance(raw, bytes) or len(raw)>MAX_MANIFEST:
        raise RecoveryError("manifest-budget-exceeded")
    try:
        manifest=json.loads(raw,object_pairs_hook=unique)
    except (UnicodeError,ValueError,RecursionError) as exc:
        raise RecoveryError("invalid-manifest-json") from exc
    if not isinstance(manifest,dict) or set(manifest)!={"schema","files"} or manifest["schema"]!="aion-checkpoint/1":
        raise RecoveryError("invalid-manifest")
    rows=manifest["files"]
    if not isinstance(rows,list) or not 1 <= len(rows) <= MAX_FILES:
        raise RecoveryError("invalid-file-count")
    total=0
    sizes={}
    names=[]
    for row in rows:
        if not isinstance(row,dict) or set(row)!={"path","size","sha256"}:
            raise RecoveryError("invalid-file-entry")
        if type(row["size"]) is not int or not 0 <= row["size"] <= MAX_FILE:
            raise RecoveryError("invalid-size")
        if not isinstance(row["sha256"],str) or SHA.fullmatch(row["sha256"]) is None:
            raise RecoveryError("invalid-digest")
        names.append(row["path"])
        total+=row["size"]
        if total>MAX_TOTAL or sizes.setdefault(row["sha256"],row["size"])!=row["size"]:
            raise RecoveryError("manifest-budget-or-size-conflict")
    names_valid(names)
    return manifest


def fresh_root(path):
    """Create a new private directory with exclusive mkdir; never overwrite an existing path."""
    p=Path(path)
    try:
        # Parent is explicitly selected by caller and must be a trusted directory.
        p.mkdir(mode=0o700,parents=False,exist_ok=False)
    except OSError as exc:
        raise RecoveryError("destination-not-new-or-unavailable") from exc
    return p


def write_new(root,name,data):
    """Write in a newly created private tree, using exclusively opened files."""
    p=parts(name)
    flags()
    directory=None
    fd=None
    try:
        directory=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        for item in p[:-1]:
            try:
                os.mkdir(item,mode=0o700,dir_fd=directory)
            except FileExistsError:
                pass
            child=os.open(item,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=directory)
            os.close(directory)
            directory=child
        fd=os.open(p[-1],os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory)
        with os.fdopen(fd,"wb") as handle:
            fd=None
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.fsync(directory)
    except OSError as exc:
        raise RecoveryError("destination-write-failed-incomplete") from exc
    finally:
        if fd is not None:
            os.close(fd)
        if directory is not None:
            os.close(directory)


def snapshot(source,names,destination):
    names_valid(names)
    rows=[]
    blobs={}
    remaining=MAX_TOTAL
    # Verify inputs before creating destination. No application state is modified.
    for name in names:
        data=read_relative(source,name,min(MAX_FILE,remaining))
        remaining-=len(data)
        key=digest(data)
        rows.append({"path":name,"size":len(data),"sha256":key})
        blobs.setdefault(key,data)
    manifest=canonical({"schema":"aion-checkpoint/1","files":rows})
    parse_manifest(manifest)
    root=fresh_root(destination)
    for key,data in sorted(blobs.items()):
        write_new(root,"blobs/"+key,data)
    # A missing manifest is an incomplete checkpoint. Manifest is committed last.
    write_new(root,"manifest.json",manifest)
    return {"schema":"aion-result/1","status":"checkpoint-created","files":len(rows),
            "unique_blobs":len(blobs),"total_bytes":MAX_TOTAL-remaining,
            "manifest_sha256":digest(manifest)}


def verified_checkpoint(checkpoint, *, expected_manifest_sha256=None):
    if expected_manifest_sha256 is not None and (not isinstance(expected_manifest_sha256, str)
            or SHA.fullmatch(expected_manifest_sha256) is None):
        raise RecoveryError('invalid-expected-manifest-digest')
    raw=read_relative(checkpoint,"manifest.json",MAX_MANIFEST)
    manifest_hash = digest(raw)
    if expected_manifest_sha256 is not None and not hmac.compare_digest(manifest_hash, expected_manifest_sha256):
        raise RecoveryError('manifest-digest-mismatch')
    manifest=parse_manifest(raw)
    blobs={}
    for row in manifest["files"]:
        key=row["sha256"]
        if key not in blobs:
            data=read_relative(checkpoint,"blobs/"+key,row["size"])
            if len(data)!=row["size"] or digest(data)!=key:
                raise RecoveryError("blob-integrity-failed")
            blobs[key]=data
        elif len(blobs[key])!=row["size"]:
            raise RecoveryError("blob-integrity-failed")
    return manifest,blobs,manifest_hash


def verify(checkpoint, *, expected_manifest_sha256=None):
    manifest,blobs,manifest_hash=verified_checkpoint(checkpoint, expected_manifest_sha256=expected_manifest_sha256)
    return {"schema":"aion-result/1","status":"verified","files":len(manifest["files"]),
            "unique_blobs":len(blobs),"manifest_sha256":manifest_hash,
            "trusted_digest_checked": expected_manifest_sha256 is not None,
            "notice":"Internal consistency only; keep a trusted manifest hash separately."}


def restore(checkpoint,destination, *, expected_manifest_sha256=None):
    # Verify every payload and retain the verified bytes before any restore writes.
    manifest,blobs,manifest_hash=verified_checkpoint(checkpoint, expected_manifest_sha256=expected_manifest_sha256)
    root=fresh_root(destination)
    for row in manifest["files"]:
        write_new(root,row["path"],blobs[row["sha256"]])
    # This marker indicates completion of this operation, not application consistency.
    # Reserved source entry names cannot conflict with it.
    try:
        fd=os.open(root/COMPLETE,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as handle:
            handle.write((manifest_hash+"\n").encode("ascii"))
            handle.flush()
            os.fsync(handle.fileno())
        directory=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except OSError as exc:
        raise RecoveryError("destination-write-failed-incomplete") from exc
    return {"schema":"aion-result/1","status":"restored-to-new-directory",
            "files":len(manifest["files"]),"unique_blobs":len(blobs),"manifest_sha256":manifest_hash,
            "trusted_digest_checked": expected_manifest_sha256 is not None}
