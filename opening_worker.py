"""One cold synthetic opening, observed before connect and the first SQL read."""
import ctypes
import json
import sqlite3
import time
from representative_residency import resident

OWNER=None

def measure(root):
    global OWNER
    lib=ctypes.CDLL(str(root/'opening_probe.so'))
    lib.opening_snapshot.argtypes=[ctypes.POINTER(ctypes.c_uint64)]
    rows=[]
    def take(name,seconds=0):
        c=(ctypes.c_uint64*4)();lib.opening_snapshot(c)
        row=dict(stage=name,at=time.monotonic(),seconds=seconds,main_read_calls=c[0],main_read_bytes=c[1],
                 wal_read_calls=c[2],wal_read_bytes=c[3],source_resident=resident(root/'source.sqlite'),
                 wal_resident=resident(root/'source.sqlite-wal'))
        rows.append(row)
    def op(name,fn):
        start=time.monotonic();v=fn();take(name,time.monotonic()-start);return v
    meta=json.loads((root/'fixture.json').read_text())
    def stats():return {n:{k:getattr((root/n).stat(),k) for k in ('st_size','st_mtime_ns','st_ctime_ns')}
                        for n in ('source.sqlite','source.sqlite-wal')}
    assert stats()==meta['source_metadata']
    take('before_connect')
    assert rows[-1]['source_resident']==rows[-1]['wal_resident']==0,'opening_not_cold'
    OWNER=op('connect',lambda:sqlite3.connect('file:'+str(root/'source.sqlite')+'?mode=ro',uri=True))
    op('pragmas',lambda:OWNER.executescript('PRAGMA query_only=ON; PRAGMA cache_size=-1024; PRAGMA mmap_size=0'))
    assert op('first_select',lambda:OWNER.execute('SELECT generation FROM meta').fetchone())==(4,)
    assert op('hot_select',lambda:OWNER.execute('SELECT generation FROM hot WHERE id=1').fetchone())==(4,)
    time.sleep(1);take('opening_stable')
    assert rows[-1]['wal_read_bytes']>=32*1024**2,'wal_read_coverage_unverified'
    assert stats()==meta['source_metadata'],'opening_changed_source'
    # Distinct follow-on integrity check on the small fixture only.
    assert op('integrity_after_opening',lambda:OWNER.execute('PRAGMA integrity_check').fetchall())==[('ok',)]
    assert stats()==meta['source_metadata'],'integrity_changed_source'
    return dict(observations=rows,source_metadata_unchanged=True,source_integrity='ok',
                sqlite_version=sqlite3.sqlite_version,eviction_during_opening=False,checkpoint_requested=False)
