"""Representative synthetic volume and a concurrent reader; no real datasets."""
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from build import build
from representative_residency import resident,evict
from reader_metrics import describe,reader_reasons

MIB=1024**2
TARGET=1600*MIB
ROOT=Path(sys.argv[2]).resolve() if len(sys.argv)>2 else None
CODE=Path(__file__).resolve().parent

def put(name,data):
    p=ROOT/name;tmp=ROOT/(name+".tmp")
    tmp.write_text(json.dumps(data,sort_keys=True));tmp.replace(p)

def state(stage,active=False): put("state.json",{"stage":stage,"cache_active":active})

def watchdog():
    while True:
        try:
            if time.time()-(ROOT/"lease").stat().st_mtime>3: os._exit(97)
        except FileNotFoundError: os._exit(98)
        time.sleep(.2)

def blob(i,g): return i.to_bytes(4,"big")+g.to_bytes(4,"big")+bytes([g%251])*3800

def update(c,g):
    c.execute("BEGIN IMMEDIATE")
    c.executemany("UPDATE hot SET generation=?,payload=? WHERE id=?",((g,blob(i,g),i) for i in range(1,257)))
    c.execute("UPDATE meta SET generation=?",(g,));c.commit()

def fixture():
    state("representative_fixture")
    src=ROOT/"source.sqlite";c=sqlite3.connect(src)
    # Construct in bounded committed batches in DELETE mode. A gigabyte-sized
    # creation transaction in WAL would breach the unchanged 64 MiB WAL guard.
    c.executescript("PRAGMA page_size=4096; PRAGMA journal_mode=DELETE; PRAGMA cache_size=-1024; PRAGMA mmap_size=0; PRAGMA synchronous=FULL; CREATE TABLE meta(generation INTEGER NOT NULL); INSERT INTO meta VALUES(0); CREATE TABLE hot(id INTEGER PRIMARY KEY,generation INTEGER NOT NULL,payload BLOB NOT NULL); CREATE TABLE padding(id INTEGER PRIMARY KEY,payload BLOB NOT NULL);")
    c.executemany("INSERT INTO hot VALUES(?,?,?)",((i,0,blob(i,0)) for i in range(1,257)))
    c.commit();evict(src)
    count=0;h=hashlib.sha256();started=time.monotonic()
    while c.execute("PRAGMA page_count").fetchone()[0]*4096<TARGET:
        batch=[]
        for i in range(count+1,count+257):
            b=blob(i,0);batch.append((i,b));h.update(i.to_bytes(4,"big"));h.update(b)
        c.executemany("INSERT INTO padding VALUES(?,?)",batch);c.commit();count+=256
        evict(src)  # Only this newly created synthetic file; never global eviction.
        if count%8192==0:
            put("fixture-progress.json",{"rows":count,"bytes":src.stat().st_size,"seconds":time.monotonic()-started})
    schema=[(x[0],x[1]) for x in c.execute("SELECT name,sql FROM sqlite_master WHERE type='table' ORDER BY name")]
    c.close();evict(src)
    assert TARGET<=src.stat().st_size<TARGET+2*MIB,"fixture_size"
    record={"target_bytes":TARGET,"source_bytes":src.stat().st_size,"padding_rows":count,"hot_rows":256,
            "padding_sha256":h.hexdigest(),"schema_sha256":hashlib.sha256(json.dumps(schema).encode()).hexdigest(),
            "creation_seconds":time.monotonic()-started,"source_resident_after_creation":resident(src)}
    put("fixture.json",record)
    return record

class Reader:
    def __init__(self,src,rows):
        self.src=src;self.rows=rows;self.mode="baseline";self.stop=threading.Event()
        self.lock=threading.Lock();self.data={};self.errors=0;self.slow=0;self.index=0
        self.error_code=None;self.last_success=time.time()
        self.thread=threading.Thread(target=self.run,daemon=True)
    def switch(self,mode):
        with self.lock: self.mode=mode
    def summary(self):
        with self.lock:
            phases={}
            for name,d in self.data.items():
                seconds=d["end"]-d["start"]
                phases[name]={"all":describe(d["all"],seconds),"hot":describe(d["hot"],seconds),"archive":describe(d["archive"],seconds)}
            return {"phases":phases,"errors":self.errors,"error_code":self.error_code,
                    "slow_consecutive":self.slow,"queries":self.index,"last_success_unix":self.last_success,
                    "active":not self.stop.is_set(),"nominal_queries_per_second":10,
                    "hot_fraction":0.8,"sqlite_pager_kib":128}
    def publish(self): put("reader.json",self.summary())
    def run(self):
        c=None
        try:
            c=sqlite3.connect("file:"+str(self.src)+"?mode=ro",uri=True,timeout=.25)
            c.executescript("PRAGMA cache_size=-128; PRAGMA mmap_size=0; PRAGMA query_only=ON")
            deadline=time.monotonic()
            while not self.stop.is_set():
                with self.lock: mode=self.mode;index=self.index
                kind="archive" if index%5==4 else "hot"
                i=(index*7919)%self.rows+1 if kind=="archive" else (index*37)%256+1
                started=time.monotonic()
                if kind=="archive":
                    got=c.execute("SELECT payload FROM padding WHERE id=?",(i,)).fetchone()
                    assert got==(blob(i,0),),"archive_content"
                else:
                    got=c.execute("SELECT generation,payload FROM hot WHERE id=?",(i,)).fetchone()
                    assert got==(4,blob(i,4)),"hot_content"
                ms=(time.monotonic()-started)*1000
                with self.lock:
                    d=self.data.setdefault(mode,{"start":started,"end":started,"all":[],"hot":[],"archive":[]})
                    d["end"]=time.monotonic();d["all"].append(ms);d[kind].append(ms)
                    self.index+=1;self.last_success=time.time();self.slow=self.slow+1 if ms>250 else 0
                    if self.slow>=2: raise RuntimeError("two_slow_queries")
                if index%5==0:self.publish()
                deadline+=.1
                self.stop.wait(max(0,deadline-time.monotonic()))
        except Exception as e:
            with self.lock:
                self.errors+=1;self.error_code=str(e) if re.fullmatch(r"[a-z0-9_]+",str(e)) else type(e).__name__
        finally:
            if c is not None:c.close()
            self.stop.set();self.publish()

def verify_replica(path,meta):
    # Disk-based full logical verification. No source scan, and no whole DB in RAM.
    c=sqlite3.connect("file:"+str(path)+"?mode=ro",uri=True)
    c.executescript("PRAGMA cache_size=-1024; PRAGMA mmap_size=0")
    try:
        assert c.execute("PRAGMA integrity_check").fetchall()==[("ok",)],"replica_integrity"
        schema=[(x[0],x[1]) for x in c.execute("SELECT name,sql FROM sqlite_master WHERE type='table' ORDER BY name")]
        assert hashlib.sha256(json.dumps(schema).encode()).hexdigest()==meta["schema_sha256"],"replica_schema"
        assert c.execute("SELECT generation FROM meta").fetchone()==(4,),"replica_generation"
        h=hashlib.sha256();n=0
        for i,g,b in c.execute("SELECT id,generation,payload FROM hot ORDER BY id"):
            assert g==4 and b==blob(i,4),"replica_hot"
            h.update(i.to_bytes(4,"big"));h.update(b);n+=1
        assert n==256,"replica_hot_count"
        ph=hashlib.sha256();n=0
        for i,b in c.execute("SELECT id,payload FROM padding ORDER BY id"):
            assert b==blob(i,0),"replica_padding"
            ph.update(i.to_bytes(4,"big"));ph.update(b);n+=1
        assert n==meta["padding_rows"] and ph.hexdigest()==meta["padding_sha256"],"replica_padding_hash"
        return {"integrity":"ok","generation":4,"padding_rows":n,"padding_sha256":ph.hexdigest(),"hot_sha256":h.hexdigest(),"schema_sha256":meta["schema_sha256"]}
    finally:c.close()

def qualification():
    assert os.sysconf("SC_PAGESIZE")==4096,"page_size"
    state("mincore_calibration")
    calibration=ROOT/"calibration.bin"
    with calibration.open("wb") as f:f.write(b"S"*(2*MIB));f.flush();os.fsync(f.fileno())
    warm=resident(calibration);evict(calibration);cold=[resident(calibration) for _ in range(3)]
    assert warm==2*MIB and cold==[0,0,0],"mincore_calibration"
    calibration.unlink()
    meta=json.loads((ROOT/"fixture.json").read_text());src=ROOT/"source.sqlite";dest=ROOT/"replica.sqlite"
    assert src.stat().st_size==meta["source_bytes"],"source_size_changed"
    c=sqlite3.connect(src)
    c.executescript("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; PRAGMA cache_size=-1024; PRAGMA mmap_size=0; PRAGMA synchronous=FULL")
    for g in range(1,5):update(c,g)
    wal=Path(str(src)+"-wal");assert 4*MIB<=wal.stat().st_size<8*MIB,"wal_fixture"
    evict(src);evict(wal)
    put("scenario.json",{"fixture":meta,"initial_wal_bytes":wal.stat().st_size,
                         "mincore_calibration":{"warm_bytes":warm,"cold_repeats_bytes":cold}})
    reader=Reader(src,meta["padding_rows"]);reader.publish();reader.thread.start()
    p=None
    try:
        state("reader_baseline",True);time.sleep(15)
        r=reader.summary();assert not reader_reasons(r["errors"],r["slow_consecutive"],time.time()-r["last_success_unix"],r["queries"],True),"baseline_reader"
        reader.switch("copy");state("representative_copy",True)
        env={"PATH":"/usr/bin:/bin","LD_PRELOAD":str(ROOT/"cache_shim.so"),
             "SYNTHETIC_SOURCE":str(src),"SYNTHETIC_COUNTERS":str(ROOT/"counters.jsonl")}
        started=time.monotonic()
        p=subprocess.Popen([str(ROOT/"rsync-lab"),str(src),str(dest)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
        out,err=p.communicate(timeout=650)
        elapsed=time.monotonic()-started;assert p.returncode==0,"rsync_exit"
        reader.switch("after");state("reader_after",True);time.sleep(15)
        reader.stop.set();reader.thread.join(timeout=3);assert not reader.thread.is_alive(),"reader_stop"
        r=reader.summary();assert r["errors"]==0,"reader_errors"
        assert all(r["phases"][x]["all"]["queries"]>=100 for x in ("baseline","copy","after")),"reader_coverage"
        counts=[json.loads(line) for line in (ROOT/"counters.jsonl").read_text().splitlines()]
        assert sum(x["read_bytes"] for x in counts)>=meta["source_bytes"],"source_read_coverage"
        assert all(x["advice_errors"]==0 for x in counts),"eviction_advice"
        state("replica_verification",True)
        check=verify_replica(dest,meta)
        state("closing_fixture",False);c.close()
        return {"fixture":meta,"reader":r,"initial_copy_seconds":elapsed,"replica":check,
                "source_counters":counts,"unchanged_lab_variant":True,
                "source_physical_hashes_compared":False,"network_namespace_requested":"private",
                "verdict":"REPRESENTATIVE_CASE_PASS"}
    finally:
        reader.stop.set();reader.thread.join(timeout=3)
        if p is not None and p.poll() is None:os.killpg(p.pid,signal.SIGKILL);p.communicate()

if __name__=="__main__":
    mode=sys.argv[1];result={"mode":mode,"status":"failed"}
    try:
        if not ROOT.name.startswith("sqlite-rsync-fictif-"):raise RuntimeError("fixture_root")
        threading.Thread(target=watchdog,daemon=True).start()
        end=time.monotonic()+15
        while not (ROOT/"GO").exists():
            if time.monotonic()>end:raise RuntimeError("start_gate_timeout")
            time.sleep(.05)
        if mode=="build":state("download_and_build");result.update(build(ROOT,CODE))
        elif mode=="fixture":result.update(fixture())
        elif mode=="qualification":result.update(qualification())
        else:raise RuntimeError("unknown_mode")
        result["status"]="pass"
    except Exception as e:
        result["error_class"]=type(e).__name__
        result["error_code"]=str(e) if re.fullmatch(r"[a-z0-9_]+",str(e)) else "details_suppressed"
    put(mode+"-result.json",result)
    time.sleep(20)
