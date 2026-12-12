from contextlib import redirect_stdout,redirect_stderr
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import hashlib,json,sys,unittest,zipfile
import release_guard as guard

class AuditReceiptTests(unittest.TestCase):
    def setUp(self):
        folder=TemporaryDirectory();self.addCleanup(folder.cleanup);self.folder=Path(folder.name)
        self.archive=self.folder/'fixture.zip';self.write_archive(b'content')
    def write_archive(self,payload):
        with zipfile.ZipFile(self.archive,'w') as writer:writer.writestr('payload',payload)
    def command(self,*args):
        out=StringIO()
        with patch.object(sys,'argv',['release_guard.py',*map(str,args)]),redirect_stdout(out),redirect_stderr(StringIO()):guard.main()
        return out.getvalue()

    def test_effective_policy_receipt(self):
        report=json.loads(self.command(self.archive,'--json','--max-entries',2))
        self.assertEqual(report['policy']['MAX_ENTRIES'],2)
        self.assertEqual(report['policy']['MAX_MEMBER'],guard.MAX_MEMBER)
        self.assertNotEqual(guard.MAX_ENTRIES,2)

    def test_outer_archive_identity(self):
        row=json.loads(self.command(self.archive,'--json'))['archives'][0]
        self.assertEqual(row['bytes'],self.archive.stat().st_size)
        self.assertEqual(row['sha256'],hashlib.sha256(self.archive.read_bytes()).hexdigest())

    def test_audit_to_hash_snapshot(self):
        original=guard.verify
        def changing(path):
            result=original(path);path.write_bytes(b'changed');return result
        with patch.object(guard,'verify',changing):
            with self.assertRaisesRegex(ValueError,'changed'):self.command(self.archive,'--json')

    def test_saved_archive_receipt(self):
        output=self.folder/'audit.json'
        self.assertEqual(self.command(self.archive,'--output',output),'')
        self.assertEqual(json.loads(output.read_text()),json.loads(self.command(self.archive,'--json')))
        saved=output.read_bytes()
        with self.assertRaises(FileExistsError):self.command(self.archive,'--output',output)
        self.assertEqual(output.read_bytes(),saved)

    def test_archive_baseline(self):
        baseline=self.folder/'baseline.json';baseline.write_text(self.command(self.archive,'--json'))
        report=json.loads(self.command(self.folder,'--json','--baseline',baseline))
        self.assertFalse(report['comparison']['changed'])
        self.write_archive(b'replacement')
        report=json.loads(self.command(self.archive,'--json','--baseline',baseline))
        self.assertEqual([(r['kind'],r['name']) for r in report['comparison']['changes']],[('changed','fixture.zip')])
        self.assertEqual(report['comparison']['baseline_sha256'],hashlib.sha256(baseline.read_bytes()).hexdigest())
        for value in ('{}','{"schema":"x","schema":"y"}','{"schema":"rudy.release.archive-report/v1","archives":[]}'):
            baseline.write_text(value)
            with self.assertRaises(ValueError):self.command(self.archive,'--baseline',baseline)

    def test_inventory_during_audit(self):
        original=guard.verify
        def adding(path):
            result=original(path);(self.folder/'extra.zip').write_bytes(path.read_bytes());return result
        with patch.object(guard,'verify',adding):
            with self.assertRaisesRegex(ValueError,'inventory changed'):self.command(self.folder,'--json')

    def test_drift_gate(self):
        baseline=self.folder/'baseline.json';baseline.write_text(self.command(self.archive,'--json'))
        self.command(self.archive,'--baseline',baseline,'--fail-on-change')
        self.write_archive(b'changed')
        out=StringIO()
        with patch.object(sys,'argv',['release_guard.py',str(self.archive),'--baseline',str(baseline),'--fail-on-change','--json']),redirect_stdout(out):
            with self.assertRaises(SystemExit) as status:guard.main()
        self.assertEqual(status.exception.code,1)
        self.assertTrue(json.loads(out.getvalue())['comparison']['changed'])
        with self.assertRaises(SystemExit):self.command(self.archive,'--fail-on-change')
