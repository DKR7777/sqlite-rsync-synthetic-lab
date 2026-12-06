import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import synthetic_handoff as handoff


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='sqlite-rsync-fictif-');self.root=Path(self.tmp.name)
        self.context={'run_id':'1','commit':'a'*40}
        (self.root/'source.sqlite').write_bytes(b'fictitious-page'*400)
        (self.root/'source.sqlite-wal').write_bytes(b'fictitious-WAL'*200)
        (self.root/'client').write_bytes(b'NEVER_EXPORT_THIS_TEST_MARKER')
        (self.root/'fixture.json').write_text(json.dumps({'final_generation':4,'wal_commits':32}))
        self.patches=[patch.object(os,'posix_fadvise',lambda *args:None,create=True),patch.object(os,'POSIX_FADV_RANDOM',1,create=True),patch.object(os,'POSIX_FADV_DONTNEED',4,create=True),patch.object(handoff,'pace',lambda *args:None)]
        for p in self.patches:p.start()
    def tearDown(self):
        for p in self.patches:p.stop()
        self.tmp.cleanup()
    def package(self):return handoff.pack(self.root,'source','copy',self.context)
    def import_dir(self):
        dest=self.root/'sqlite-rsync-fictif-import';dest.mkdir();return dest
    def test_roundtrip_exact_hashes_and_no_keys(self):
        meta=self.package();inbox=self.root/'export_source';dest=self.import_dir()
        got=handoff.unpack(dest,inbox,meta['manifest_sha256'],'source',self.context)
        self.assertEqual(len(got['verified_files']),2)
        self.assertEqual({p.name for p in inbox.iterdir()},{'source.sqlite.gz','source.sqlite-wal.gz','manifest.json'})
        self.assertEqual((self.root/'source.sqlite').read_bytes(),(dest/'source.sqlite').read_bytes())
    def test_bad_manifest_digest_refused(self):
        self.package()
        with self.assertRaisesRegex(AssertionError,'manifest_digest'):handoff.unpack(self.import_dir(),self.root/'export_source','0'*64,'source',self.context)
    def test_wrong_run_binding_refused(self):
        meta=self.package()
        with self.assertRaisesRegex(AssertionError,'handoff_context'):handoff.unpack(self.import_dir(),self.root/'export_source',meta['manifest_sha256'],'source',dict(self.context,run_id='2'))
    def test_compressed_corruption_refused(self):
        meta=self.package();p=self.root/'export_source/source.sqlite.gz';data=bytearray(p.read_bytes());data[-1]^=1;p.write_bytes(data)
        with self.assertRaisesRegex(AssertionError,'compressed_digest'):handoff.unpack(self.import_dir(),self.root/'export_source',meta['manifest_sha256'],'source',self.context)
    def test_extra_file_refused(self):
        meta=self.package();(self.root/'export_source/client').write_bytes(b'fictitious')
        with self.assertRaisesRegex(AssertionError,'extra_handoff_file'):handoff.unpack(self.import_dir(),self.root/'export_source',meta['manifest_sha256'],'source',self.context)
    def test_partial_replica_never_promoted(self):
        with self.assertRaisesRegex(AssertionError,'partial_export_forbidden'):handoff.pack(self.root,'replica','stop',self.context)
    def test_uncompressed_digest_refused(self):
        self.package();p=self.root/'export_source/manifest.json';data=json.loads(p.read_bytes());data['files'][0]['sha256']='0'*64;raw=handoff.canonical(data);p.write_bytes(raw)
        with self.assertRaisesRegex(AssertionError,'uncompressed_digest'):handoff.unpack(self.import_dir(),p.parent,hashlib.sha256(raw).hexdigest(),'source',self.context)


if __name__=='__main__':unittest.main()
