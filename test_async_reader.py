"""Real in-memory SQLite queries; no network, model, or disk workload."""
import sqlite3
import unittest
from unittest.mock import patch
from diagnostic_events import Tracker
from diagnostic_worker import blob,read_queries


class Stop:
    def __init__(self):self.stopped=False
    def is_set(self):return self.stopped
    def wait(self,_):pass


class AsyncReaderTests(unittest.TestCase):
    def setUp(self):
        self.c=sqlite3.connect(':memory:')
        self.c.executescript('CREATE TABLE hot(id INTEGER PRIMARY KEY,generation INTEGER,payload BLOB); CREATE TABLE padding(id INTEGER PRIMARY KEY,payload BLOB)')
        self.c.executemany('INSERT INTO hot VALUES(?,?,?)',((i,4,blob(i,4)) for i in range(1,257)))
        self.c.executemany('INSERT INTO padding VALUES(?,?)',((i,blob(i,0)) for i in range(1,17)))
        self.c.commit();self.stop=Stop();self.events=[]
    def tearDown(self):self.c.close()
    def emit(self,role,kind,**fields):
        self.events.append(dict(role=role,kind=kind,**fields))
        if kind=='query_end' and fields['q']==20:self.stop.stopped=True
    def test_real_queries_work_with_all_measurement_file_writes_forbidden(self):
        with patch('builtins.open',side_effect=AssertionError('unexpected_file_write')), \
             patch('pathlib.Path.write_text',side_effect=AssertionError('unexpected_file_write')), \
             patch('pathlib.Path.replace',side_effect=AssertionError('unexpected_file_rename')), \
             patch('os.write',side_effect=AssertionError('unexpected_file_write')):
            read_queries(self.c,16,['load'],self.stop,self.emit)
        q=[e for e in self.events if e['kind']=='query_end']
        self.assertEqual(len(q),20);self.assertTrue(all(x['ok'] for x in q))
        self.assertEqual(sum(x['class']=='archive' for x in q),4)
        self.assertEqual(self.events[-1]['kind'],'reader_done')
        self.assertFalse(any(e['kind'].startswith('publish') for e in self.events))
    def test_corrupt_fictitious_value_is_refused(self):
        self.c.execute('UPDATE hot SET payload=? WHERE id=1',(b'wrong fictitious value',));self.c.commit()
        with self.assertRaises(RuntimeError):read_queries(self.c,16,['load'],self.stop,self.emit)
        self.assertFalse(self.events[-1]['ok'])
    def test_sql_failure_emits_failed_end(self):
        self.c.execute('DROP TABLE hot');self.c.commit()
        with self.assertRaises(sqlite3.OperationalError):read_queries(self.c,16,['load'],self.stop,self.emit)
        self.assertEqual(self.events[-1]['kind'],'query_end');self.assertFalse(self.events[-1]['ok'])
    def test_broken_channel_never_falls_back_to_disk(self):
        def broken(*a,**kw):raise BlockingIOError('synthetic backpressure')
        with patch('builtins.open',side_effect=AssertionError('disk_fallback')):
            with self.assertRaises(BlockingIOError):read_queries(self.c,16,['load'],self.stop,broken)
    def test_no_disk_mode_accepts_live_sql_over_three_seconds(self):
        t=Tracker(legacy_publication=False);seq=0
        def send(kind,at,**kw):
            nonlocal seq
            seq+=1;t.accept(dict(seq=seq,kind=kind,role='reader',tid=1,at=at,**kw),at+.001)
        send('reader_start',1)
        for q in range(1,51):
            start=1+q*.1;send('query_begin',start,q=q)
            send('query_end',start+.001,q=q,ms=1,ok=True)
            self.assertEqual(t.reasons(start+.002),[])
        self.assertIsNone(t.observation(6.002)['published_sql_age'])
    def test_writer_events_cannot_mask_stalled_sql(self):
        t=Tracker(legacy_publication=False)
        t.accept(dict(seq=1,kind='reader_start',role='reader',tid=1,at=1),1.001)
        t.accept(dict(seq=2,kind='write_end',role='writer',tid=2,at=4,bytes=100),4.001)
        self.assertIn('concurrent_reader_progress_lost',t.reasons(4.01))
    def test_no_disk_mode_rejects_old_publications(self):
        t=Tracker(legacy_publication=False)
        with self.assertRaises(ValueError):
            t.accept(dict(seq=1,kind='publish_begin',role='reader',tid=1,at=1,last_sql=1,bytes=100),1.001)
    def test_silent_channel_refuses(self):
        t=Tracker(legacy_publication=False)
        t.accept(dict(seq=1,kind='reader_start',role='reader',tid=1,at=1),1.001)
        self.assertIn('telemetry_channel_silent',t.reasons(4.01))


if __name__=='__main__':unittest.main()
