"""Command interface for portable release-archive verification."""
import argparse
import os
import json
import hashlib
import stat
from pathlib import Path
from contextlib import contextmanager

SUFFIXES=(".zip",".jar",".nupkg",".whl",".tar.gz",".tgz",".tar.xz")

def candidates(path,limit):
    if path.is_file() or path.is_symlink():
        return [path]
    if not path.is_dir():
        raise ValueError("release input must be a file or directory")
    files=[]
    with os.scandir(path) as entries:
        for count,entry in enumerate(entries,1):
            if count>limit:
                raise ValueError("release staging directory has too many entries")
            if entry.name.lower().endswith(SUFFIXES):
                files.append(Path(entry.path))
    if not files:
        raise ValueError("no release archives were found")
    return sorted(files)

def positive_limit(hard):
    def parse(value):
        try:
            number=int(value)
        except ValueError as error:
            raise argparse.ArgumentTypeError("expected a positive integer") from error
        if not 1<=number<=hard:
            raise argparse.ArgumentTypeError(f"limit must be between 1 and {hard}")
        return number
    return parse

@contextmanager
def scoped_limits(namespace,values):
    previous={key:namespace[key] for key in values}
    try:
        namespace.update(values)
        yield
    finally:
        namespace.update(previous)

def same_snapshot(expected,actual):
    return stat.S_ISREG(actual.st_mode) and os.path.samestat(expected,actual) and expected.st_size==actual.st_size and expected.st_mtime_ns==actual.st_mtime_ns

def checked_snapshot(path,expected):
    if not same_snapshot(expected,path.lstat()):raise ValueError("archive changed during audit")

def outer_identity(path,limit,expected):
    checked_snapshot(path,expected)
    if expected.st_size>limit:raise ValueError("archive exceeds receipt hashing ceiling")
    digest=hashlib.sha256();remaining=expected.st_size
    with path.open("rb") as stream:
        if not same_snapshot(expected,os.fstat(stream.fileno())):raise ValueError("archive changed while opening")
        while remaining:
            chunk=stream.read(min(65536,remaining))
            if not chunk:raise ValueError("archive changed while hashing")
            digest.update(chunk);remaining-=len(chunk)
        if stream.read(1) or not same_snapshot(expected,os.fstat(stream.fileno())):raise ValueError("archive changed while hashing")
    checked_snapshot(path,expected)
    return expected.st_size,digest.hexdigest()

def load_baseline(path):
    # The digest describes the exact baseline bytes, not an authenticity claim.
    with path.open("rb") as stream:raw=stream.read(8*1024*1024+1)
    if len(raw)>8*1024*1024:raise ValueError("baseline exceeds eight MiB")
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result:raise ValueError("duplicate baseline JSON field")
            result[key]=value
        return result
    def forbidden(value):raise ValueError("baseline JSON requires finite integer numbers")
    try:value=json.loads(raw,object_pairs_hook=unique,parse_float=forbidden,parse_constant=forbidden)
    except (RecursionError,UnicodeError) as error:raise ValueError("invalid or deeply nested baseline JSON") from error
    stack=[(value,0)]
    while stack:
        item,depth=stack.pop()
        if depth>64:raise ValueError("baseline nesting exceeds 64 levels")
        if isinstance(item,dict):stack.extend((v,depth+1) for v in item.values())
        elif isinstance(item,list):stack.extend((v,depth+1) for v in item)
    if not isinstance(value,dict) or value.get("schema")!="rudy.release.archive-report/v1":raise ValueError("unsupported baseline schema")
    rows=value.get("archives")
    if not isinstance(rows,list) or not 1<=len(rows)<=8192:raise ValueError("baseline requires 1..8192 archive identities")
    identities={}
    for row in rows:
        if not isinstance(row,dict):raise ValueError("invalid baseline archive identity")
        name=row.get("name");digest=row.get("sha256");size=row.get("bytes")
        if not isinstance(name,str) or not name or len(name.encode("utf-8"))>255 or any(c in name for c in ("/","\\","\0")):raise ValueError("invalid baseline archive name")
        if name in identities:raise ValueError("duplicate baseline archive name")
        if not isinstance(digest,str) or len(digest)!=64 or any(c not in "0123456789abcdef" for c in digest):raise ValueError("baseline lacks a lowercase SHA-256 identity")
        if type(size) is not int or not 1<=size<=512*1024*1024:raise ValueError("invalid baseline archive size")
        identities[name]=digest
    return identities,hashlib.sha256(raw).hexdigest()

def compare_baseline(path,rows):
    before,digest=load_baseline(path);after={row["name"]:row["sha256"] for row in rows};changes=[]
    for name in sorted(before.keys()|after.keys()):
        if before.get(name)==after.get(name):continue
        kind="added" if name not in before else "removed" if name not in after else "changed"
        changes.append(dict(name=name,kind=kind,before_sha256=before.get(name),after_sha256=after.get(name)))
    return dict(baseline_sha256=digest,changed=bool(changes),changes=changes)

def archive_main(namespace):
    parser=argparse.ArgumentParser(description=namespace.get("__doc__"))
    parser.add_argument("input",type=Path,help="one release archive or a staging directory")
    parser.add_argument("--json",action="store_true",help="emit a complete deterministic JSON audit report")
    parser.add_argument("--max-archive-bytes",type=positive_limit(namespace["MAX_ARCHIVE"]),help="lower the built-in MAX_ARCHIVE limit")
    parser.add_argument("--max-total-bytes",type=positive_limit(namespace["MAX_TOTAL"]),help="lower the built-in MAX_TOTAL limit")
    parser.add_argument("--max-member-bytes",type=positive_limit(namespace["MAX_MEMBER"]),help="lower the built-in MAX_MEMBER limit")
    parser.add_argument("--max-entries",type=positive_limit(namespace["MAX_ENTRIES"]),help="lower the built-in MAX_ENTRIES limit")
    parser.add_argument("--max-path-metadata-bytes",type=positive_limit(namespace["MAX_PATH_METADATA"]),help="lower the built-in MAX_PATH_METADATA limit")
    parser.add_argument("--max-gzip-streams",type=positive_limit(namespace["MAX_GZIP_STREAMS"]),help="lower the built-in MAX_GZIP_STREAMS limit")
    parser.add_argument("--max-xz-streams",type=positive_limit(namespace["MAX_XZ_STREAMS"]),help="lower the built-in MAX_XZ_STREAMS limit")
    parser.add_argument("--max-tar-extension-bytes",type=positive_limit(namespace["MAX_TAR_EXTENSION_BYTES"]),help="lower the built-in MAX_TAR_EXTENSION_BYTES limit")
    parser.add_argument("--max-tar-extension-total",type=positive_limit(namespace["MAX_TAR_EXTENSION_TOTAL"]),help="lower the built-in MAX_TAR_EXTENSION_TOTAL limit")
    parser.add_argument("--max-tar-extension-depth",type=positive_limit(namespace["MAX_TAR_EXTENSION_DEPTH"]),help="lower the built-in MAX_TAR_EXTENSION_DEPTH limit")
    parser.add_argument("--max-zip-directory-bytes",type=positive_limit(namespace["MAX_ZIP_DIRECTORY_BYTES"]),help="lower the built-in MAX_ZIP_DIRECTORY_BYTES limit")
    parser.add_argument("--max-envelope-bytes",type=positive_limit(namespace["MAX_ENVELOPE_BYTES"]),help="lower the total decoded TAR envelope ceiling")
    parser.add_argument("--output",type=Path,help="save the JSON audit receipt to a new file")
    parser.add_argument("--baseline",type=Path,help="compare outer archive identities with a saved receipt")
    parser.add_argument("--fail-on-change",action="store_true",help="exit 1 when a baseline comparison finds changed archive identities")
    args=parser.parse_args()
    if args.fail_on_change and args.baseline is None:parser.error("--fail-on-change requires --baseline")
    files=candidates(args.input,namespace.get("MAX_STAGE_ENTRIES",8192))
    overrides={}
    if args.max_archive_bytes is not None: overrides["MAX_ARCHIVE"]=args.max_archive_bytes
    if args.max_total_bytes is not None: overrides["MAX_TOTAL"]=args.max_total_bytes
    if args.max_member_bytes is not None: overrides["MAX_MEMBER"]=args.max_member_bytes
    if args.max_entries is not None: overrides["MAX_ENTRIES"]=args.max_entries
    if args.max_path_metadata_bytes is not None: overrides["MAX_PATH_METADATA"]=args.max_path_metadata_bytes
    if args.max_gzip_streams is not None: overrides["MAX_GZIP_STREAMS"]=args.max_gzip_streams
    if args.max_xz_streams is not None: overrides["MAX_XZ_STREAMS"]=args.max_xz_streams
    if args.max_tar_extension_bytes is not None: overrides["MAX_TAR_EXTENSION_BYTES"]=args.max_tar_extension_bytes
    if args.max_tar_extension_total is not None: overrides["MAX_TAR_EXTENSION_TOTAL"]=args.max_tar_extension_total
    if args.max_tar_extension_depth is not None: overrides["MAX_TAR_EXTENSION_DEPTH"]=args.max_tar_extension_depth
    if args.max_zip_directory_bytes is not None: overrides["MAX_ZIP_DIRECTORY_BYTES"]=args.max_zip_directory_bytes
    if args.max_envelope_bytes is not None: overrides["MAX_ENVELOPE_BYTES"]=args.max_envelope_bytes
    snapshots={file:file.lstat() for file in files}
    results=[]
    policy={}
    with scoped_limits(namespace,overrides):
        policy={key:namespace[key] for key in sorted(namespace) if key.startswith("MAX_") and type(namespace[key]) is int}
        for file in files:
            count,total=namespace["verify"](file)
            size,digest=outer_identity(file,namespace["MAX_ARCHIVE"],snapshots[file])
            results.append(dict(name=file.name,entries=count,uncompressed_bytes=total,bytes=size,sha256=digest))
    if args.input.is_dir() and candidates(args.input,namespace.get("MAX_STAGE_ENTRIES",8192))!=files:
        raise ValueError("release archive inventory changed during audit")
    for file,info in snapshots.items():checked_snapshot(file,info)
    if args.json or args.output is not None or args.baseline is not None:
        report=dict(schema="rudy.release.archive-report/v1",policy=policy,archive_count=len(results),archives=results,
                    entries=sum(row["entries"] for row in results),uncompressed_bytes=sum(row["uncompressed_bytes"] for row in results))
        if args.baseline is not None:report["comparison"]=compare_baseline(args.baseline,results)
        if args.output is not None:
            from release_receipts import write_receipt
            write_receipt(args.output,report)
        else:print(json.dumps(report,sort_keys=True))
    else:
        print("Verified release archives:",len(results))

    if args.fail_on_change and report["comparison"]["changed"]:raise SystemExit(1)
