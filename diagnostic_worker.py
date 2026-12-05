"""Small fictitious SQLite reader plus 96 MiB of bounded concurrent writes."""
import json
import os
from pathlib import Path
import sqlite3
import sys
import threading
import time
from diagnostic_events import Emitter, safe_emit
from representative_residency import resident, evict
from reader_metrics import describe

MIB=1024**2
TARGET=8*MIB
WRITE_BYTES=96*MIB


def blob(i,g):return i.to_bytes(4,'big')+g.to_bytes(4,'big')+bytes([g%251])*3800


def main(root,sockpath):
    if not root.name.startswith('sqlite-rsync-fictif-'):raise RuntimeError('fixture_root')
    emitter=Emitter(sockpath)
    def emit(role,kind,**fields):return safe_emit(emitter,role,kind,**fields)
    def watchdog():
        while True:
            try:
                if time.time()-(root/'lease').stat().st_mtime>3:os._exit(97)
            except FileNotFoundError:os._exit(98)
            time.sleep(.2)
    threading.Thread(target=watchdog,daemon=True).start()
    deadline=time.monotonic()+15
    while not (root/'GO').exists():
        if time.monotonic()>deadline:os._exit(96)
        time.sleep(.05)
    emit('control','hello')
    calibration=root/'calibration.bin'
    with calibration.open('wb') as f:f.write(b'S'*(2*MIB));f.flush();os.fsync(f.fileno())
    warm=resident(calibration);evict(calibration);cold=[resident(calibration) for _ in range(3)]
    assert warm==2*MIB and cold==[0,0,0]
    calibration.unlink()
    src=root/'source.sqlite'
    c=sqlite3.connect(src)
    c.executescript('PRAGMA page_size=4096; PRAGMA journal_mode=DELETE; PRAGMA cache_size=-1024; PRAGMA mmap_size=0; PRAGMA synchronous=FULL; CREATE TABLE hot(id INTEGER PRIMARY KEY,generation INTEGER NOT NULL,payload BLOB NOT NULL); CREATE TABLE padding(id INTEGER PRIMARY KEY,payload BLOB NOT NULL);')
    c.executemany('INSERT INTO hot VALUES(?,?,?)',((i,0,blob(i,0)) for i in range(1,257)));c.commit();evict(src)
    rows=0
    while src.stat().st_size<TARGET:
        c.executemany('INSERT INTO padding VALUES(?,?)',((i,blob(i,0)) for i in range(rows+1,rows+257)))
        c.commit();rows+=256;evict(src)
    c.execute('PRAGMA journal_mode=WAL');c.execute('PRAGMA wal_autocheckpoint=0')
    for g in range(1,5):
        c.executemany('UPDATE hot SET generation=?,payload=? WHERE id=?',((g,blob(i,g),i) for i in range(1,257)));c.commit()
    wal=Path(str(src)+'-wal');evict(src);evict(wal)
    emit('control','fixture',bytes=src.stat().st_size,rows=rows,wal=wal.stat().st_size,warm=warm,cold=sum(cold))
    phase=['baseline'];stop=threading.Event()
    def reader():
        try:
            con=sqlite3.connect('file:'+str(src)+'?mode=ro',uri=True,timeout=.25)
            con.executescript('PRAGMA query_only=ON; PRAGMA cache_size=-128; PRAGMA mmap_size=0')
            emit('reader','reader_start');index=0;data={};deadline=time.monotonic()
            while not stop.is_set():
                mode=phase[0];kind='archive' if index%5==4 else 'hot'
                i=(index*7919)%rows+1 if kind=='archive' else (index*37)%256+1
                emit('reader','query_begin',q=index+1,phase=mode,**{'class':kind})
                start=time.monotonic();ok=False
                try:
                    if kind=='archive':ok=con.execute('SELECT payload FROM padding WHERE id=?',(i,)).fetchone()==(blob(i,0),)
                    else:ok=con.execute('SELECT generation,payload FROM hot WHERE id=?',(i,)).fetchone()==(4,blob(i,4))
                finally:
                    ms=(time.monotonic()-start)*1000
                    last_sql=emit('reader','query_end',q=index+1,phase=mode,ms=ms,ok=ok,**{'class':kind})
                if not ok:os._exit(90)
                d=data.setdefault(mode,{'start':start,'end':start,'all':[],'hot':[],'archive':[]})
                d['end']=time.monotonic();d['all'].append(ms);d[kind].append(ms)
                index+=1
                if (index-1)%5==0:
                    # Preserve the old write/rename path on purpose, with independent events.
                    summary={k:{n:describe(v[n],v['end']-v['start']) for n in ('all','hot','archive')} for k,v in data.items()}
                    raw=json.dumps(dict(phases=summary,queries=index,last_success_unix=time.time(),errors=0))
                    emit('reader','publish_begin',last_sql=last_sql,bytes=len(raw))
                    start=time.monotonic();tmp=root/'reader.json.tmp'
                    tmp.write_text(raw);tmp.replace(root/'reader.json')
                    emit('reader','publish_end',ms=(time.monotonic()-start)*1000)
                deadline+=.1;stop.wait(max(0,deadline-time.monotonic()))
            con.close();emit('reader','reader_done')
        except Exception:
            emit('reader','error');os._exit(91)
    def writer():
        try:
            emit('writer','writer_begin',bytes=WRITE_BYTES)
            fd=os.open(root/'bounded-write.bin',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            block=b'F'*(64*1024);total=0;started=time.monotonic()
            try:
                for index in range(96):
                    emit('writer','write_begin',index=index,bytes=total)
                    start=time.monotonic()
                    for _ in range(16):
                        n=os.write(fd,block)
                        if n!=len(block):raise RuntimeError('short_write')
                        total+=n
                        # Logical writes also capped at 8 MiB/s; kernel io.max unchanged.
                        time.sleep(max(0,started+total/(8*MIB)-time.monotonic()))
                    emit('writer','write_end',index=index,bytes=total,ms=(time.monotonic()-start)*1000)
                emit('writer','sync_begin',bytes=total);start=time.monotonic();os.fsync(fd)
                emit('writer','writer_done',bytes=total,ms=(time.monotonic()-start)*1000)
            finally:os.close(fd)
        except Exception:
            emit('writer','error');os._exit(92)
    emit('control','phase',phase='baseline')
    rt=threading.Thread(target=reader);rt.start();time.sleep(15)
    phase[0]='load';emit('control','phase',phase='load')
    wt=threading.Thread(target=writer);wt.start();wt.join(timeout=120)
    if wt.is_alive():emit('control','error');os._exit(93)
    phase[0]='after';emit('control','phase',phase='after');time.sleep(15)
    stop.set();rt.join(timeout=3)
    if rt.is_alive():emit('control','error');os._exit(94)
    # Keep the idle WAL owner open until supervisor stops the unit: no checkpoint adds work.
    emit('control','phase',phase='done');emit('control','complete')
    time.sleep(20)


if __name__=='__main__':
    try:main(Path(sys.argv[1]),sys.argv[2])
    except Exception:os._exit(95)
