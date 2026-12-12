"""Exclusive JSON receipt persistence shared by release audit commands."""
import json,os
def write_receipt(path,report):
    payload=json.dumps(report,sort_keys=True)+"\n";identity=None
    try:
        with path.open("x",encoding="utf-8",newline="\n") as output:
            identity=os.fstat(output.fileno());output.write(payload);output.flush()
    except BaseException:
        if identity is not None:
            try:
                if os.path.samestat(identity,path.lstat()):path.unlink()
            except OSError:pass
        raise
