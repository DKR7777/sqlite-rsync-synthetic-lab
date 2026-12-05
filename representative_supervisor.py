"""Outside worker cgroup: numeric observations and immediate fail-closed stop."""
import http.server
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.request
import preflight
from representative_residency import resident
from cache_gate import cache_reasons
from reader_metrics import reader_reasons

MIB=1024**2
BOUND=16*MIB


class Witness(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200);self.end_headers();self.wfile.write(b"synthetic-ready")
    def log_message(self,*args): pass


def checked(args): return preflight.command(args)


def phase(root,code,mode,device,witness):
    unit="sqlite-rsync-lab-"+mode+"-"+str(os.getpid())+".service"
    cg=None;started=time.monotonic();reasons=[];samples=[];result={"phase":mode}
    first=preflight.snapshot(root)
    reasons+=preflight.gate(first,initial=True)
    if reasons: return dict(result,reasons=reasons,status="refused")
    (root/"GO").unlink(missing_ok=True)
    (root/"lease").touch()
    props=["CPUQuota=25%","CPUQuotaPeriodSec=100ms","MemoryMax=402653184","MemorySwapMax=0",
           "TasksMax=16","MemoryAccounting=yes","IOAccounting=yes","CPUAccounting=yes",
           "RuntimeMaxSec=900","TimeoutStopSec=3","LimitFSIZE=2147483648",
           "WorkingDirectory="+str(root),"KillMode=control-group",
           "StandardOutput=null","StandardError=null",
           "IOReadBandwidthMax=/dev/block/"+device+" 8388608",
           "IOWriteBandwidthMax=/dev/block/"+device+" 8388608"]
    if mode in ("fixture","qualification"): props.append("PrivateNetwork=yes")
    created=False; previous=first; cpu_busy=0.;slow=0;last_log=0
    try:
        checked(["systemd-run","--quiet","--unit="+unit]+["--property="+x for x in props]
                +["/usr/bin/python3","-B",str(code/"representative_worker.py"),mode,str(root)])
        created=True
        rel=checked(["systemctl","show",unit,"--property=ControlGroup","--value"])
        if rel!="/system.slice/"+unit: raise RuntimeError("cgroup_path")
        cg=Path("/sys/fs/cgroup"+rel)
        caps={p:(cg/p).read_text().strip() for p in ("cpu.max","memory.max","memory.swap.max","io.max","pids.max")}
        result["caps"]=caps;reasons+=preflight.verify_caps(caps,device)
        if reasons: raise RuntimeError("effective_caps")
        pids=(cg/"cgroup.procs").read_text().split()
        if not pids or any("0::"+rel not in Path("/proc",p,"cgroup").read_text().splitlines() for p in pids):
            raise RuntimeError("membership")
        for pid in pids:
            line=next(x for x in Path("/proc",pid,"limits").read_text().splitlines() if x.startswith("Max file size"))
            if line.split()[3:5]!=["2147483648","2147483648"]:raise RuntimeError("file_size_limit")
        result["file_size_limit_bytes"]=2147483648
        (root/"GO").touch()
        while not reasons:
            tick=time.monotonic();(root/"lease").touch()
            s=preflight.snapshot(root);s["elapsed"]=tick-started
            reasons+=preflight.gate(s,first)
            st=json.loads((root/"state.json").read_text()) if (root/"state.json").exists() else {"stage":"starting","cache_active":False}
            s["stage"]=st["stage"]
            s["memory_current"]=int((cg/"memory.current").read_text())
            s["memory_peak"]=int((cg/"memory.peak").read_text())
            s["memory_events"]=preflight.numbers(cg/"memory.events")
            ms=preflight.numbers(cg/"memory.stat")
            s["anon"]=ms["anon"];s["file_cache"]=ms["file"]
            s["swap_current"]=int((cg/"memory.swap.current").read_text())
            s["worker_psi"]=preflight.psi(cg/"memory.pressure")
            s["worker_cpu"]=preflight.numbers(cg/"cpu.stat")
            s["worker_io"]=(cg/"io.stat").read_text().strip()
            if s["memory_current"]>384*MIB or s["swap_current"] or any(s["memory_events"].get(k,0) for k in ("max","oom","oom_kill")):
                reasons.append("worker_memory_limit")
            if s["worker_psi"]["full"]["avg10"]>0: reasons.append("worker_memory_psi")
            current=s["cpu_ticks"]; prev=previous["cpu_ticks"]
            total=sum(current)-sum(prev); idle=(current[3]+current[4])-(prev[3]+prev[4])
            s["cpu_nonidle_percent"]=100*(total-idle)/total if total else 0
            cpu_busy=cpu_busy+max(.1,tick-last_tick) if s["cpu_nonidle_percent"]>80 and 'last_tick' in locals() else 0
            if cpu_busy>15: reasons.append("cpu_busy_15s")
            last_tick=tick;previous=s
            s["wal_bytes"]=(root/"source.sqlite-wal").stat().st_size if (root/"source.sqlite-wal").exists() else 0
            if s["wal_bytes"]>64*MIB: reasons.append("wal_over_64MiB")
            if st.get("cache_active"):
                s["source_resident"]=resident(root/"source.sqlite")
                s["wal_resident"]=resident(root/"source.sqlite-wal")
                s["replica_resident"]=resident(root/"replica.sqlite")
                reasons+=cache_reasons(s["source_resident"],s["wal_resident"])
            if (root/"reader.json").exists():
                reader=json.loads((root/"reader.json").read_text())
                age=max(0,time.time()-reader["last_success_unix"])
                s["reader_queries"]=reader["queries"]
                s["reader_errors"]=reader["errors"]
                s["reader_slow_consecutive"]=reader["slow_consecutive"]
                s["reader_heartbeat_age"]=age
                if reader["active"] or reader["errors"]:
                    reasons+=reader_reasons(reader["errors"],reader["slow_consecutive"],age,reader["queries"])
            t=time.monotonic()
            with urllib.request.urlopen("http://127.0.0.1:"+str(witness.server_port)+"/synthetic-health",timeout=.3) as r:
                status=r.status;r.read()
            latency=(time.monotonic()-t)*1000;s["witness_ms"]=latency;s["witness_status"]=status
            slow=slow+1 if latency>250 else 0
            if status!=200 or slow>=2: reasons.append("witness_health")
            if s["elapsed"]>900: reasons.append("duration")
            s["reasons"]=list(reasons);samples.append(s)
            if tick-last_log>.5 or reasons:
                print("SAMPLE_JSON="+json.dumps(s,sort_keys=True),flush=True);last_log=tick
            if (root/(mode+"-result.json")).exists():
                result["worker"]=json.loads((root/(mode+"-result.json")).read_text())
                if result["worker"]["status"]!="pass": reasons.append("worker_case_failed")
                break
            if checked(["systemctl","show",unit,"--property=ActiveState","--value"])!="active":
                reasons.append("worker_stopped_early");break
            time.sleep(max(0,.1-(time.monotonic()-tick)))
    except Exception as e:
        reasons.append("supervisor_"+type(e).__name__)
    finally:
        # Capture partial progress even after a safety stop; never label it a pass.
        for name in ("fixture","fixture-progress","scenario","reader"):
            if (root/(name+".json")).exists():
                result[name]=json.loads((root/(name+".json")).read_text())
        if created:
            try:
                checked(["systemctl","stop",unit])
                active=checked(["systemctl","show",unit,"--property=ActiveState","--value"])
                result["cleanup_verified"]=active=="inactive" and (cg is None or not cg.exists())
                if not result["cleanup_verified"]: reasons.append("cleanup_unverified")
                # Reset only this lab unit's failure marker, if any.
                subprocess.run(["systemctl","reset-failed",unit],capture_output=True,check=False)
            except Exception: reasons.append("stop_failed")
        result["reasons"]=sorted(set(reasons));result["status"]="pass" if not reasons else "refused"
        result["sample_count"]=len(samples)
        if samples:
            result["peaks"]={k:max(s.get(k,0) for s in samples) for k in ("memory_peak","file_cache","anon","wal_bytes","witness_ms")}
            result["peaks"]["source_plus_wal_resident"]=max(s.get("source_resident",0)+s.get("wal_resident",0) for s in samples)
        return result


def main():
    if os.geteuid()!=0 or os.uname().sysname!="Linux": raise RuntimeError("root_linux_required")
    code=Path(__file__).resolve().parent
    root=Path(tempfile.mkdtemp(prefix="sqlite-rsync-fictif-",dir=code))
    out={"schema":1,"scope":"synthetic-only","phases":[],"production_access":False}
    server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Witness)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    try:
        device=checked(["findmnt","-n","-o","MAJ:MIN","-T",str(root)])
        block=Path("/sys/dev/block",device).resolve()
        if (block/"partition").exists(): device=(block.parent/"dev").read_text().strip()
        for mode in ("build","fixture","qualification"):
            p=phase(root,code,mode,device,server);out["phases"].append(p)
            if p["status"]!="pass": break
        if (root/"variant.patch").exists():
            # Patch contains only upstream/generic laboratory source, no data.
            (code/"variant.generated.patch").write_text((root/"variant.patch").read_text())
        out["verdict"]="REPRESENTATIVE_FIXTURE_AND_READER_PASS" if len(out["phases"])==3 and all(x["status"]=="pass" for x in out["phases"]) else "NOT_QUALIFIED"
    finally:
        server.shutdown();server.server_close()
        # Only the fresh synthetic directory created above; no other path.
        shutil.rmtree(root)
        out["synthetic_directory_removed"]=not root.exists()
        print("QUALIFICATION_JSON="+json.dumps(out,sort_keys=True),flush=True)
    raise SystemExit(0 if out.get("verdict")=="REPRESENTATIVE_FIXTURE_AND_READER_PASS" else 1)


if __name__=="__main__": main()
