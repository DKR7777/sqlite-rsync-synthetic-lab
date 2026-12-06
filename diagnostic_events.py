"""Bounded numeric telemetry; no SQL, payloads, environment or credentials."""
import json
import math
import os
import socket
import threading
import time

MAX_PACKET = 1024
MAX_EVENTS = 20000
KINDS = {'hello', 'phase', 'fixture', 'reader_start', 'query_begin', 'query_end',
         'publish_begin', 'publish_end', 'reader_done', 'writer_begin',
         'write_begin', 'write_end', 'sync_begin', 'writer_done', 'complete', 'error'}
PHASES = {'setup', 'baseline', 'load', 'after', 'done'}
FIELDS = {'seq', 'kind', 'role', 'tid', 'at', 'phase', 'q', 'class', 'ms', 'ok',
          'bytes', 'rows', 'wal', 'warm', 'cold', 'last_sql', 'index'}


class Emitter:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.sock.setblocking(False)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
        self.path = str(path)
        self.lock = threading.Lock()
        self.seq = 0

    def emit(self, role, kind, **fields):
        with self.lock:
            self.seq += 1
            data = dict(seq=self.seq, role=role, kind=kind,
                        tid=threading.get_native_id(), at=time.monotonic(), **fields)
            raw = json.dumps(data, separators=(',', ':'), allow_nan=False).encode()
            if len(raw) > MAX_PACKET:
                raise RuntimeError('oversized_event')
            # Never wait for the collector or fall back to writing telemetry to disk.
            n = self.sock.sendto(raw, self.path)
            if n != len(raw):
                raise RuntimeError('incomplete_event')
            return data['at']


def safe_emit(emitter, role, kind, **fields):
    try:
        return emitter.emit(role, kind, **fields)
    except Exception:
        # A failed nonblocking send is fatal; supervisor records exit status 89.
        os._exit(89)


class Tracker:
    def __init__(self, legacy_publication=True):
        self.legacy_publication = legacy_publication
        self.last_received = None
        self.seq = 0
        self.phase = 'setup'
        self.active = False
        self.pending = None
        self.pending_at = None
        self.last_sql = None
        self.last_publish_sql = None
        self.q = 0
        self.slow = 0
        self.max_lag_ms = 0
        self.events = []
        self.roles = {}
        self.errors = []
        self.complete = False
        self.writer_bytes = 0
        self.fixture = None
        self.pending_publish_sql = None

    def accept(self, e, received):
        if (set(e) - FIELDS or not {'seq','kind','role','tid','at'} <= set(e)
            or type(e['seq']) is not int or e['seq'] != self.seq + 1
            or e['seq'] > MAX_EVENTS or e['kind'] not in KINDS
            or e['role'] not in {'control','reader','writer'}
            or type(e['tid']) is not int or e['tid'] <= 0):
            raise ValueError('invalid_event')
        for key in ('at','ms','last_sql','bytes','rows','wal','warm','cold','index','q'):
            if key in e and (type(e[key]) not in (int,float) or not math.isfinite(e[key]) or e[key]<0):
                raise ValueError('invalid_numeric_event')
        if 'phase' in e and e['phase'] not in PHASES:
            raise ValueError('invalid_phase')
        if 'class' in e and e['class'] not in {'hot','archive'}:
            raise ValueError('invalid_query_class')
        if 'ok' in e and type(e['ok']) is not bool:
            raise ValueError('invalid_status')
        if not self.legacy_publication and e['kind'] in {'publish_begin','publish_end'}:
            raise ValueError('disk_publication_forbidden')
        lag = received - e['at']
        if lag < 0 or lag > 3 or (self.events and e['at'] < self.events[-1]['at']):
            raise ValueError('channel_delay_or_clock')
        self.max_lag_ms = max(self.max_lag_ms, lag*1000)
        self.last_received = received
        self.seq = e['seq']; self.roles[e['role']] = e['tid']
        e = dict(e, received=received, delivery_ms=lag*1000)
        self.events.append(e)
        k=e['kind']
        if k == 'phase': self.phase=e['phase']
        elif k == 'fixture': self.fixture=e
        elif k == 'reader_start':
            self.active=True; self.last_sql=e['at']; self.last_publish_sql=e['at']
        elif k == 'query_begin':
            if not self.active or self.pending or e['q']!=self.q+1: raise ValueError('query_sequence')
            self.pending='sqlite'; self.pending_at=e['at']
        elif k == 'query_end':
            if self.pending!='sqlite' or e['q']!=self.q+1: raise ValueError('query_pair')
            self.q=e['q'];self.pending=None;self.pending_at=None;self.last_sql=e['at']
            self.slow=self.slow+1 if e['ms']>250 else 0
            if not e['ok']:self.errors.append('reader_content_or_sql_error')
        elif k == 'publish_begin':
            if self.pending or e['last_sql']!=self.last_sql:raise ValueError('publication_sequence')
            self.pending='legacy_publication';self.pending_at=e['at'];self.pending_publish_sql=e['last_sql']
        elif k == 'publish_end':
            if self.pending!='legacy_publication':raise ValueError('publication_pair')
            self.last_publish_sql=self.pending_publish_sql
            self.pending=None;self.pending_at=None
        elif k == 'reader_done':
            if self.pending:raise ValueError('unfinished_reader')
            self.active=False
        elif k == 'write_end':self.writer_bytes=e['bytes']
        elif k == 'complete':
            if self.active or self.pending:raise ValueError('premature_completion')
            self.complete=True
        elif k == 'error':self.errors.append('worker_reported_error')

    def observation(self, now):
        return dict(phase=self.phase,queries=self.q,active=self.active,pending=self.pending,
                    pending_seconds=now-self.pending_at if self.pending_at is not None else 0,
                    sql_age=now-self.last_sql if self.last_sql is not None else None,
                    published_sql_age=now-self.last_publish_sql if self.legacy_publication and self.last_publish_sql is not None else None,
                    channel_age=now-self.last_received if self.last_received is not None else None,
                    legacy_publication_enabled=self.legacy_publication,
                    consecutive_slow=self.slow,events=self.seq,max_delivery_ms=self.max_lag_ms,
                    writer_bytes=self.writer_bytes)

    def reasons(self, now):
        result=list(self.errors)
        if self.slow>=2:result.append('concurrent_reader_two_slow_queries')
        if self.active:
            if now-self.last_sql>3:result.append('concurrent_reader_progress_lost')
            if self.last_received is None or now-self.last_received>3:result.append('telemetry_channel_silent')
            # Old diagnostic remains replayable; corrected reader has no disk publication.
            if self.legacy_publication and now-self.last_publish_sql>3:result.append('legacy_measurement_stale')
        return result
