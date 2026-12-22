"""Explicit local snapshot, verify and safe recovery CLI."""
import argparse
import json
import sys
from . import __version__, RecoveryError, snapshot, verify, restore

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version",action="version",version=__version__)
    command=parser.add_subparsers(dest="command",required=True)
    snap=command.add_parser("snapshot")
    snap.add_argument("--source",required=True)
    snap.add_argument("--file",action="append",required=True)
    snap.add_argument("--destination",required=True)
    snap.add_argument("--record-executable", action="store_true", help="Record only owner executable flag in schema v2")
    check=command.add_parser("verify")
    check.add_argument("--checkpoint",required=True)
    check.add_argument("--expect-manifest-sha256", help="Separately trusted SHA-256 of exact manifest bytes")
    check.add_argument("--require-trusted-anchor", action="store_true")
    recover=command.add_parser("restore")
    recover.add_argument("--checkpoint",required=True)
    recover.add_argument("--destination",required=True)
    recover.add_argument("--expect-manifest-sha256", help="Refuse unless exact manifest matches this trusted digest")
    recover.add_argument("--require-trusted-anchor", action="store_true")
    recover.add_argument("--restore-executable", action="store_true", help="Explicitly apply owner executable flags from an anchored v2 checkpoint")
    args=parser.parse_args(argv)
    try:
        if args.command=="snapshot":
            result=snapshot(args.source,args.file,args.destination,record_executable=args.record_executable)
        elif args.command=="verify":
            result=verify(args.checkpoint,expected_manifest_sha256=args.expect_manifest_sha256,
                          require_trusted_anchor=args.require_trusted_anchor)
        else:
            result=restore(args.checkpoint,args.destination,expected_manifest_sha256=args.expect_manifest_sha256,
                           require_trusted_anchor=args.require_trusted_anchor,
                           restore_executable=args.restore_executable)
    except RecoveryError as exc:
        print(json.dumps({"status":"refused","reason":str(exc)}),file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True))
    return 0

if __name__=="__main__":
    raise SystemExit(main())
