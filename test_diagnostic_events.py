import json
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from diagnostic_events import Emitter, Tracker


class EventTests(unittest.TestCase):
    def setUp(self):self.t=Tracker();self.seq=0
    def event(self,kind,at,**kw):
        self.seq+=1
        e=dict(seq=self.seq,kind=kind,at=at,tid=1,role='reader',**kw)
        self.t.accept(e,at+.001)
        return e
    def start(self):self.event('reader_start',1)
    def query(self,q=1,start=1.1,ms=1):
        self.event('query_begin',start,q=q,phase='baseline',**{'class':'hot'})
        self.event('query_end',start+ms/1000,q=q,phase='baseline',ms=ms,ok=True,**{'class':'hot'})
    def test_sql_wait_is_distinct(self):
        self.start();self.event('query_begin',1.1,q=1,phase='baseline',**{'class':'hot'})
        self.assertEqual(self.t.observation(4.01)['pending'],'sqlite')
        self.assertIn('concurrent_reader_progress_lost',self.t.reasons(4.01))
    def test_publication_wait_is_distinct(self):
        self.start();self.query();self.event('publish_begin',1.2,last_sql=1.101,bytes=200)
        self.assertEqual(self.t.observation(4.01)['pending'],'legacy_publication')
        self.assertIn('legacy_measurement_stale',self.t.reasons(4.01))
        self.assertNotIn('concurrent_reader_progress_lost',self.t.reasons(4.01))
    def test_new_channel_does_not_refresh_legacy_guard(self):
        self.start();self.query();self.event('hello',3.9)
        self.assertIn('legacy_measurement_stale',self.t.reasons(4.01))
    def test_valid_complete_pairs(self):
        self.start();self.query();self.event('publish_begin',1.2,last_sql=1.101,bytes=200)
        self.event('publish_end',1.3,ms=100);self.event('reader_done',1.4);self.event('complete',1.5)
        self.assertTrue(self.t.complete);self.assertEqual(self.t.reasons(8),[])
    def test_sequence_gap_rejected(self):
        with self.assertRaises(ValueError):self.t.accept(dict(seq=2,kind='hello',role='reader',at=1,tid=1),1.01)
    def test_payload_field_rejected(self):
        with self.assertRaises(ValueError):self.event('hello',1,private_text='synthetic forbidden field')
    def test_delayed_channel_rejected(self):
        with self.assertRaises(ValueError):self.t.accept(dict(seq=1,kind='hello',role='reader',at=1,tid=1),4.01)
    def test_nan_rejected(self):
        with self.assertRaises(ValueError):self.event('hello',float('nan'))
    def test_unmatched_query_end_rejected(self):
        self.start()
        with self.assertRaises(ValueError):self.event('query_end',1.1,q=1,ms=1,ok=True)
    def test_two_slow_queries_stop(self):
        self.start();self.query(ms=251);self.query(q=2,start=1.5,ms=251)
        self.assertIn('concurrent_reader_two_slow_queries',self.t.reasons(1.8))
    def test_failed_result_stop(self):
        self.start();self.event('query_begin',1.1,q=1)
        self.event('query_end',1.2,q=1,ms=100,ok=False)
        self.assertIn('reader_content_or_sql_error',self.t.reasons(1.3))
    def test_no_completion_while_query_pending(self):
        self.start();self.event('query_begin',1.1,q=1)
        with self.assertRaises(ValueError):self.event('complete',1.2)
    @unittest.skipUnless(sys.platform == 'linux', 'Linux transport test; runs on the GitHub runner')
    def test_real_nonblocking_numeric_datagram(self):
        with tempfile.TemporaryDirectory(prefix='sqd-',dir='/tmp') as tmp:
            path=Path(tmp)/'events';r=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)
            r.bind(str(path));r.settimeout(.2);e=Emitter(path)
            try:
                e.emit('control','hello')
                data=json.loads(r.recv(1024));self.assertEqual(data['seq'],1)
                self.assertEqual(data['kind'],'hello');self.assertFalse(e.sock.getblocking())
            finally:e.sock.close();r.close()
    @unittest.skipUnless(sys.platform == 'linux', 'Linux transport test; runs on the GitHub runner')
    def test_saturated_socket_refuses_instead_of_waiting(self):
        with tempfile.TemporaryDirectory(prefix='sqd-',dir='/tmp') as tmp:
            path=Path(tmp)/'events';r=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)
            r.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096);r.bind(str(path));e=Emitter(path)
            try:
                with self.assertRaises((BlockingIOError,OSError)):
                    for _ in range(10000):e.emit('control','hello')
            finally:e.sock.close();r.close()


if __name__=='__main__':unittest.main()
