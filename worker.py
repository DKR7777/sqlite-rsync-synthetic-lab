"""Synthetic workload only. Runs inside one resource-limited systemd unit."""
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
from residency import resident, evict

MIB=1024**2
ROOT=Path(sys.argv[2]).resolve() if len(sys.argv)>2 else None
CODE=Path(__file__).resolve().parent


def put(name,data):
    p=ROOT/name; tmp=ROOT/(name+".tmp")
    tmp.write_text(json.dumps(data,sort_keys=True)); tmp.replace(p)


def state(stage,active=False):
    put("state.json",{"stage":stage,"cache_active":active})


def wait_gate():
    end=time.monotonic()+15
    while not (ROOT/"GO").exists():
        if time.monotonic()>end: raise RuntimeError("start_gate_timeout")
        time.sleep(.05)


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
    c.execute("UPDATE meta SET generation=?",(g,)); c.commit()


def verify(path,expected):
    c=sqlite3.connect("file:"+str(path)+"?mode=ro",uri=True)
    try:
        assert c.execute("PRAGMA integrity_check").fetchall()==[("ok",)], "integrity"
        schema=[(x[0],x[1]) for x in c.execute("SELECT name,sql FROM sqlite_master WHERE type='table' ORDER BY name")]
        assert [x[0] for x in schema]==["hot","meta","padding"], "schema"
        assert c.execute("SELECT generation FROM meta").fetchone()==(expected,), "meta_generation"
        digest=hashlib.sha256(); n=0
        for i,g,p in c.execute("SELECT id,generation,payload FROM hot ORDER BY id"):
            assert g==expected and p==blob(i,g), "mixed_generation"
            digest.update(i.to_bytes(4,"big")); digest.update(p); n+=1
        assert n==256, "hot_rows"
        pd=hashlib.sha256(); n=0
        for i,p in c.execute("SELECT id,payload FROM padding ORDER BY id"):
            assert p==blob(i,0), "padding_mismatch"
            pd.update(i.to_bytes(4,"big"));pd.update(p);n+=1
        assert n==8192, "padding_rows"
        return {"integrity":"ok","generation":expected,"hot_rows":256,"padding_rows":8192,
                "hot_sha256":digest.hexdigest(),"padding_sha256":pd.hexdigest(),
                "schema_sha256":hashlib.sha256(json.dumps(schema).encode()).hexdigest()}
    finally: c.close()


def physical_hash(path):
    # Bound this verification reader too; no whole-file read into memory/cache.
    fd=os.open(path,os.O_RDONLY); h=hashlib.sha256(); offset=0
    try:
        os.posix_fadvise(fd,0,0,os.POSIX_FADV_RANDOM)
        while True:
            b=os.pread(fd,1024**2,offset)
            if not b: break
            h.update(b)
            os.posix_fadvise(fd,offset,len(b),os.POSIX_FADV_DONTNEED)
            offset+=len(b)
    finally: os.close(fd)
    return h.hexdigest()


def qualification():
    assert os.sysconf("SC_PAGESIZE")==4096, "page_size"
    state("calibration")
    calibration=ROOT/"calibration.bin"
    with calibration.open("wb") as f:
        f.write(b"S"*(2*MIB));f.flush();os.fsync(f.fileno())
    warm=resident(calibration);evict(calibration)
    cold=[resident(calibration) for _ in range(3)]
    assert warm==2*MIB and cold==[0,0,0], "mincore_calibration"
    calibration.unlink()
    results={"mincore_calibration":{"warm_bytes":warm,"cold_repeats_bytes":cold},"cases":[],
             "python_sqlite_version":sqlite3.sqlite_version,"network_namespace":"private"}
    state("fixture")
    src=ROOT/"source.sqlite"; dest=ROOT/"replica.sqlite"
    c=sqlite3.connect(src)
    c.executescript("PRAGMA page_size=4096; PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; PRAGMA cache_size=-1024; PRAGMA mmap_size=0; PRAGMA synchronous=FULL; CREATE TABLE meta(generation INTEGER NOT NULL); INSERT INTO meta VALUES(0); CREATE TABLE hot(id INTEGER PRIMARY KEY,generation INTEGER NOT NULL,payload BLOB NOT NULL); CREATE TABLE padding(id INTEGER PRIMARY KEY,payload BLOB NOT NULL);")
    c.executemany("INSERT INTO hot VALUES(?,?,?)",((i,0,blob(i,0)) for i in range(1,257)))
    c.executemany("INSERT INTO padding VALUES(?,?)",((i,blob(i,0)) for i in range(1,8193)))
    c.commit();c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    for generation in range(1,5): update(c,generation)
    wal=Path(str(src)+"-wal")
    assert 4*MIB<=wal.stat().st_size<8*MIB, "representative_wal"
    assert src.stat().st_size>16*MIB, "source_exceeds_cache_bound"
    results["fixture"]={"source_bytes":src.stat().st_size,"initial_wal_bytes":wal.stat().st_size,"cache_bound_bytes":16*MIB}
    evict(src);evict(wal)
    state("copies",True)
    counter=ROOT/"counters.jsonl"
    env={"PATH":"/usr/bin:/bin","LD_PRELOAD":str(ROOT/"cache_shim.so"),
         "SYNTHETIC_SOURCE":str(src),"SYNTHETIC_COUNTERS":str(counter)}

    def copy_case(name,expected,concurrent=False):
        state(name,True)
        before=[physical_hash(src),physical_hash(wal)]
        previous_lines=len(counter.read_text().splitlines()) if counter.exists() else 0
        args=[str(ROOT/"rsync-lab"),str(src),str(dest)]
        local=dict(env)
        if concurrent:
            snap=ROOT/"snapshot";release=ROOT/"release"
            local.update(SYNTHETIC_SNAPSHOT=str(snap),SYNTHETIC_RELEASE=str(release))
        started=time.monotonic()
        p=subprocess.Popen(args,env=local,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
        try:
            if concurrent:
                deadline=time.monotonic()+8
                while not snap.exists():
                    if p.poll() is not None or time.monotonic()>deadline: raise RuntimeError("snapshot_rendezvous")
                    time.sleep(.01)
                update(c,expected+1);update(c,expected+2)
                committed_while_snapshot_open=True
                release.write_text("release")
            out,err=p.communicate(timeout=120)
            assert p.returncode==0, "rsync_exit"
        finally:
            if p.poll() is None:
                os.killpg(p.pid,signal.SIGKILL);p.communicate()
        elapsed=time.monotonic()-started
        counts=[json.loads(line) for line in counter.read_text().splitlines()[previous_lines:]]
        assert counts and sum(x["read_calls"] for x in counts)>0, "shim_not_observed"
        assert all(x["advice_errors"]==0 for x in counts), "eviction_advice_error"
        if name=="initial": assert sum(x["read_bytes"] for x in counts)>16*MIB, "insufficient_source_reads"
        after=[physical_hash(src),physical_hash(wal)]
        if not concurrent: assert before==after, "source_main_or_wal_changed"
        check=verify(dest,expected)
        case={"case":name,"seconds":elapsed,"replica":check,"source_read_counters":counts,
              "source_physical_hashes_unchanged":None if concurrent else before==after,
              "wal_bytes":wal.stat().st_size}
        if concurrent:
            case.update(writer_generations=[expected+1,expected+2],snapshot_generation=expected,
                        two_commits_before_reader_release=committed_while_snapshot_open,
                        live_source_generation=c.execute("SELECT generation FROM meta").fetchone()[0])
            assert case["live_source_generation"]==expected+2, "writer_generation"
        results["cases"].append(case)

    copy_case("initial",4)
    update(c,5);copy_case("incremental",5)
    copy_case("unchanged",5)
    copy_case("concurrent_wal",5,True)
    copy_case("catch_up",7)
    # Missing/malformed origins may never produce a promotable result.
    for name in ("missing", "malformed"):
        p=ROOT/(name+".sqlite")
        if name=="malformed": p.write_bytes(b"synthetic-not-sqlite")
        r=subprocess.run([str(ROOT/"rsync-lab"),str(p),str(ROOT/(name+"-replica.sqlite"))],env=env,capture_output=True,timeout=10)
        assert r.returncode!=0, "invalid_origin_accepted"
        results["cases"].append({"case":name,"rejected":True,"exit_code":r.returncode})
    # Stop an open read snapshot. Existing replica must remain usable.
    state("interruption",True)
    snap=ROOT/"snapshot-interrupt"; release=ROOT/"release-never"
    env2=dict(env,SYNTHETIC_SNAPSHOT=str(snap),SYNTHETIC_RELEASE=str(release))
    p=subprocess.Popen([str(ROOT/"rsync-lab"),str(src),str(dest)],env=env2,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
    deadline=time.monotonic()+8
    while not snap.exists() and p.poll() is None and time.monotonic()<deadline: time.sleep(.01)
    try:
        assert snap.exists(), "interrupt_rendezvous"
        os.killpg(p.pid,signal.SIGKILL);p.communicate(timeout=5)
        assert p.returncode!=0, "interrupt_exit"
    finally:
        if p.poll() is None: os.killpg(p.pid,signal.SIGKILL);p.communicate()
    results["cases"].append({"case":"interrupt_before_transfer","rejected":True,"existing_replica":verify(dest,7),"partial_copy_promoted":False})
    # Do not let the creator's final checkpoint masquerade as reader mutation.
    state("closing_fixture",False);c.close()
    results["verdict"]="SYNTHETIC_CASES_PASS"
    return results


if __name__=="__main__":
    mode=sys.argv[1]; result={"mode":mode,"status":"failed"}
    try:
        if not ROOT.name.startswith("sqlite-rsync-fictif-"): raise RuntimeError("fixture_root")
        threading.Thread(target=watchdog,daemon=True).start()
        wait_gate()
        if mode=="build": state("download_and_build"); result.update(build(ROOT,CODE))
        elif mode=="qualification": result.update(qualification())
        else: raise RuntimeError("unknown_mode")
        result["status"]="pass"
    except Exception as e:
        result["error_class"]=type(e).__name__
        result["error_code"]=str(e) if re.fullmatch(r"[a-z0-9_]+",str(e)) else "details_suppressed"
    put(mode+"-result.json",result)
    # Allow the external supervisor to capture peaks before it stops this unit.
    time.sleep(20)
