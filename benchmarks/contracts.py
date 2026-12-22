"""Controlled synthetic recovery cases; no personal files, no live database."""
import json
import sys
import tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from aion_vault import RecoveryError,snapshot,verify,restore

def main():
    snapshots=restored=bytes_exact=files_exact=refused_mutation=refused_overwrite=source_unchanged=0
    logical_bytes=stored_blob_bytes=0
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        for i in range(32):
            case=root/str(i);case.mkdir()
            source=case/"source";source.mkdir()
            (source/"sub").mkdir()
            names=["a.bin","sub/b.bin","c.bin","d.bin"]
            data=[bytes([i])*512,bytes([i])*512,bytes([i+32])*256,bytes([i+64])*128]
            for n,raw in zip(names,data): (source/n).write_bytes(raw)
            cp=case/"checkpoint";dest=case/"restored";bad=case/"bad"
            snapshot(source,names,cp);snapshots+=verify(cp)["status"]=="verified"
            logical_bytes+=sum(len(x) for x in data)
            stored_blob_bytes+=sum(p.stat().st_size for p in (cp/"blobs").iterdir())
            restored+=restore(cp,dest)["status"]=="restored-to-new-directory"
            for n,raw in zip(names,data):
                if (dest/n).read_bytes()==raw: files_exact+=1;bytes_exact+=len(raw)
            try: restore(cp,dest)
            except RecoveryError: refused_overwrite+=1
            blob=next((cp/"blobs").iterdir())
            blob.write_bytes(b"x"*blob.stat().st_size)
            try: restore(cp,bad)
            except RecoveryError: refused_mutation+=not bad.exists()
            source_unchanged+=all((source/n).read_bytes()==raw for n,raw in zip(names,data))
    result={"schema":"aion-contract/1","synthetic_only":True,"checkpoint_cases":32,
            "verified_checkpoints":snapshots,"successful_new_directory_restores":restored,
            "byte_identical_files":files_exact,"byte_identical_payload_bytes":bytes_exact,
            "corruption_refused_before_restore":refused_mutation,"existing_destination_refused":refused_overwrite,
            "source_unchanged":source_unchanged,"logical_payload_bytes":logical_bytes,
            "stored_blob_payload_bytes":stored_blob_bytes,
            "payload_dedup_percent":round((1-stored_blob_bytes/logical_bytes)*100,2),
            "notice":"Controlled small synthetic cases; blob bytes exclude manifests and filesystem overhead, no power-loss, database consistency, encryption or production recovery claim."}
    print(json.dumps(result,indent=2))
    return 0 if snapshots==restored==refused_mutation==refused_overwrite==source_unchanged==32 and files_exact==128 and bytes_exact==logical_bytes else 1
if __name__=="__main__":
    raise SystemExit(main())
