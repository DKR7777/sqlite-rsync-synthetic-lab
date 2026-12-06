import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from recovery_verify import validate
from transfer_accounting import check


class AccountingTests(unittest.TestCase):
    def setUp(self):
        self.source=[dict(read_bytes=4096,read_calls=1,advice_errors=0)]
        self.replica=[dict(written_bytes=4096,flushes=1,failures=0)]
    def test_partial_byte_counter_is_not_completeness_claim(self):check(self.source,self.replica)
    def test_empty_source_rejected(self):
        with self.assertRaisesRegex(AssertionError,'source_instrumentation_missing'):check([],self.replica)
    def test_empty_replica_rejected(self):
        with self.assertRaisesRegex(AssertionError,'replica_instrumentation_missing'):check(self.source,[])
    def test_eviction_failure_rejected(self):
        self.source[0]['advice_errors']=1
        with self.assertRaisesRegex(AssertionError,'source_eviction_errors'):check(self.source,self.replica)
    def test_flush_failure_rejected(self):
        self.replica[0]['failures']=1
        with self.assertRaisesRegex(AssertionError,'replica_cache_control'):check(self.source,self.replica)


class CompleteValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='sqlite-rsync-fictif-');self.root=Path(self.tmp.name)
        def blob(i,g):return i.to_bytes(4,'big')+g.to_bytes(4,'big')+bytes([g%251])*3800
        c=sqlite3.connect(self.root/'source.sqlite')
        c.executescript('CREATE TABLE meta(generation INTEGER NOT NULL); INSERT INTO meta VALUES(4); CREATE TABLE hot(id INTEGER PRIMARY KEY,generation INTEGER NOT NULL,payload BLOB NOT NULL); CREATE TABLE padding(id INTEGER PRIMARY KEY,payload BLOB NOT NULL);')
        c.executemany('INSERT INTO hot VALUES(?,?,?)',((i,4,blob(i,4)) for i in range(1,257)))
        h=hashlib.sha256()
        for i in range(1,4):
            b=blob(i,0);h.update(i.to_bytes(4,'big'));h.update(b);c.execute('INSERT INTO padding VALUES(?,?)',(i,b))
        c.commit();schema=[(x[0],x[1]) for x in c.execute("SELECT name,sql FROM sqlite_master WHERE type='table' ORDER BY name")];c.close()
        (self.root/'fixture.json').write_text(json.dumps(dict(schema_sha256=hashlib.sha256(json.dumps(schema).encode()).hexdigest(),padding_rows=3,padding_sha256=h.hexdigest())))
        (self.root/'replica.sqlite').write_bytes((self.root/'source.sqlite').read_bytes())
    def tearDown(self):self.tmp.cleanup()
    def test_both_complete_validations_match(self):
        a=validate(self.root,'source');b=validate(self.root,'replica')
        for k in ('padding_sha256','hot_sha256','schema_sha256'):self.assertEqual(a[k],b[k])
        self.assertEqual(a['integrity'],'ok');self.assertEqual(a['padding_rows'],3)
    def test_source_padding_corruption_rejected(self):
        c=sqlite3.connect(self.root/'source.sqlite');c.execute('UPDATE padding SET payload=? WHERE id=3',(b'fictitious-corruption',));c.commit();c.close()
        with self.assertRaises(AssertionError):validate(self.root,'source')
    def test_replica_missing_row_rejected(self):
        c=sqlite3.connect(self.root/'replica.sqlite');c.execute('DELETE FROM padding WHERE id=3');c.commit();c.close()
        with self.assertRaises(AssertionError):validate(self.root,'replica')


if __name__=='__main__':unittest.main()
