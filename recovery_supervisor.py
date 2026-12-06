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
from cache_policy import cache_reasons, BOUND, LEGACY_BOUND, monitor_source
from diagnostic_supervisor import Collector
from recovery_stop import stop_and_prove, identity
from io_probe import group_blocked_io
from reader_metrics import describe
import sys

MIB=1024**2



class Witness(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200);self.end_headers();self.wfile.write(b"synthetic-ready")
    def log_message(self,*args): pass


def checked(args): return preflight.command(args)


def phase(root,code,mode,device,witness):
    modes=['build','fixture','copy','stop','verify_copy','verify_stop','ssh_original','ssh_isolated','build_observer','fixture_open','opening','export_source','export_replica','import_source','import_replica','verify_source','verify_replica','build_helpers','handoff_probe']
    unit="sqlite-rsync-diagnostic-"+str(os.getpid())+str(modes.index(mode))+".service"
    sockdir=Path(tempfile.mkdtemp(prefix='sqr-'));collector=None;fault_trigger=None;blocked_previous=None;blocked_since=None
    copy_started=None;performed_stop=None;expired_candidates=0
    cg=None;started=time.monotonic();reasons=[];samples=[];result={"phase":mode}
    first=preflight.snapshot(root)
    reasons+=preflight.gate(first,initial=True)
    if reasons:
        shutil.rmtree(sockdir)
        return dict(result,reasons=reasons,status="refused")
    (root/"state.json").write_text(json.dumps({"stage":"starting_"+mode}))
    (root/"GO").unlink(missing_ok=True)
    (root/"lease").touch()
    props=["CPUQuota=25%","CPUQuotaPeriodSec=100ms","MemoryMax=402653184","MemorySwapMax=0",
           "TasksMax=16","MemoryAccounting=yes","IOAccounting=yes","CPUAccounting=yes",
           "RuntimeMaxSec=900","TimeoutStopSec=3","LimitFSIZE=2147483648",
           "WorkingDirectory="+str(root),"KillMode=control-group",
           "StandardOutput=null","StandardError=null",
           "IOReadBandwidthMax=/dev/block/"+device+" 8388608",
           "IOWriteBandwidthMax=/dev/block/"+device+" 8388608"]
    if mode!="build": props.append("PrivateNetwork=yes")
    binds=[]
    if mode in ('copy','stop','export_source','verify_source'):
        binds += [str(root/n)+':'+str(root/n) for n in ('source.sqlite','source.sqlite-wal')]
    if mode in ('export_replica','verify_replica'):
        binds += [str(root/n)+':'+str(root/n) for n in ('replica.sqlite','replica.sqlite-wal') if (root/n).exists()]
    if mode in ('ssh_isolated','copy','stop'):
        # A fictitious, non-usable password field, visible only in this unit's mount namespace.
        # Never read or edit the runner's shadow file or any existing account.
        shadow=root/'synthetic-shadow'
        shadow.write_text('root:synthetic-disabled-password:0:0:99999:7:::\n');shadow.chmod(0o600)
        binds.append(str(shadow)+':/etc/shadow')
    if binds:props.append('BindReadOnlyPaths='+' '.join(binds))
    created=False; previous=first; cpu_busy=0.;slow=0;last_log=0
    try:
        if mode in ('copy','stop'):collector=Collector(sockdir/'events','/system.slice/'+unit)
        worker_command=["/usr/bin/python3","-B",str(code/"recovery_worker.py"),mode,str(root),str(sockdir/"events")]
        if mode=="opening":worker_command=["/usr/bin/env","LD_PRELOAD="+str(root/"opening_probe.so"),"SYNTHETIC_SOURCE="+str(root/"source.sqlite")]+worker_command
        checked(["systemd-run","--quiet","--unit="+unit]+["--property="+x for x in props]
                +worker_command)
        created=True
        rel=checked(["systemctl","show",unit,"--property=ControlGroup","--value"])
        if rel!="/system.slice/"+unit: raise RuntimeError("cgroup_path")
        if '0::'+rel in Path('/proc/self/cgroup').read_text().splitlines():raise RuntimeError('supervisor_inside_worker_cgroup')
        result['supervisor_outside_worker_cgroup']=True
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
        if mode!='build':
            for pid in pids:
                if os.readlink('/proc/'+pid+'/ns/net')==os.readlink('/proc/self/ns/net'):raise RuntimeError('private_network')
            result['network_namespace_private']=True
        if collector is not None:collector.thread.start()
        if monitor_source(mode):
            result["before_sql_release"]={"at":time.monotonic(),"source_resident":resident(root/"source.sqlite"),"wal_resident":resident(root/"source.sqlite-wal"),"limit_bytes":BOUND}
            reasons+=cache_reasons(result["before_sql_release"]["source_resident"],result["before_sql_release"]["wal_resident"])
            if reasons:raise RuntimeError("initial_cache_guard")
        (root/"GO").touch()
        while not reasons:
            candidate=None
            tick=time.monotonic();(root/"lease").touch()
            s=preflight.snapshot(root);s["elapsed"]=tick-started
            reasons+=preflight.gate(s,first)
            st=json.loads((root/"state.json").read_text()) if (root/"state.json").exists() else {"stage":"starting","cache_active":False}
            s["stage"]=st["stage"];s["phase"]=mode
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
            if monitor_source(mode):
                s["source_resident"]=resident(root/"source.sqlite")
                s["wal_resident"]=resident(root/"source.sqlite-wal")
                s["replica_resident"]=resident(root/"replica.sqlite")
                s["legacy_16MiB_exceeded"]=s["source_resident"]+s["wal_resident"]>LEGACY_BOUND
                reasons+=cache_reasons(s["source_resident"],s["wal_resident"])
            if collector is not None:
                with collector.lock:
                    tracker=collector.tracker;s['reader']=tracker.observation(time.monotonic())
                    reasons+=tracker.reasons(time.monotonic())+collector.errors
            s['worker_io_psi']=preflight.psi(cg/'io.pressure')
            if mode=='stop' and st['stage']=='ssh_copy':
                if copy_started is None:copy_started=tick
                probe=group_blocked_io(cg,root);s['blocked_file_io']=probe
                if probe and blocked_previous==probe:
                    if tick-blocked_since>=.1:candidate=probe
                else:
                    blocked_previous=probe;blocked_since=tick
                if tick-copy_started>650:reasons.append('no_sustained_blocked_file_io_observed')
            t=time.monotonic()
            with urllib.request.urlopen("http://127.0.0.1:"+str(witness.server_port)+"/synthetic-health",timeout=.3) as r:
                status=r.status;r.read()
            latency=(time.monotonic()-t)*1000;s["witness_ms"]=latency;s["witness_status"]=status
            slow=slow+1 if latency>250 else 0
            if status!=200 or slow>=2: reasons.append("witness_health")
            if s["elapsed"]>900: reasons.append("duration")
            if candidate and not reasons:
                known=list(collector.identities.values()) if collector is not None else []
                # All health/resource gates above are still applied. The final
                # IO observation and request are adjacent inside this function;
                # no logging or fixture reads intervene between them.
                attempted=stop_and_prove(unit,cg,known,lambda:group_blocked_io(cg,root),
                                         expected_io=candidate,only_if_current=True)
                if attempted is None:
                    expired_candidates+=1;blocked_previous=None;blocked_since=None
                else:
                    performed_stop=attempted;fault_trigger=candidate
            s['expired_candidates_before_request']=expired_candidates
            s["reasons"]=list(reasons);samples.append(s)
            if tick-last_log>.5 or reasons or fault_trigger:
                print("SAMPLE_JSON="+json.dumps(s,sort_keys=True),flush=True);last_log=tick
            if fault_trigger and not reasons:
                result['fault_trigger']=fault_trigger
                result['trigger_elapsed']=s['elapsed']
                break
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
        for name in ("fixture","fixture-progress","transfer-pid","source-protection","transfer-evidence"):
            if (root/(name+".json")).exists():
                result[name]=json.loads((root/(name+".json")).read_text())
        if created:
            try:
                known=list(collector.identities.values()) if collector is not None else []
                proof=performed_stop if performed_stop is not None else stop_and_prove(unit,cg,known)
                result['stop_proof']=proof;result['cleanup_verified']=proof['cleanup_verified'];reasons+=proof['reasons']
                if proof['resources_gone']:subprocess.run(['systemctl','reset-failed',unit],capture_output=True,check=False)
            except Exception as e:reasons.append('stop_proof_'+type(e).__name__)
        if collector is not None:
            if collector.thread.ident is not None:
                if not collector.close():reasons.append('collector_stop_unverified')
            else:collector.sock.close()
            tracker=collector.tracker
            result['event_count']=tracker.seq;result['channel_errors']=collector.errors
            result['max_delivery_ms']=tracker.max_lag_ms
            result['reader_phases']={}
            for name in ('baseline','load','after'):
                qs=[e for e in tracker.events if e['kind']=='query_end' and e['phase']==name]
                result['reader_phases'][name]=describe([e['ms'] for e in qs],qs[-1]['at']-qs[0]['at'] if len(qs)>1 else 0)
            if mode=='copy' and not reasons and (not tracker.complete or any(x['queries']<100 for x in result['reader_phases'].values())):reasons.append('incomplete_reader_coverage')
            if collector.errors:reasons.append('collector_error')
        if mode=='stop' and not fault_trigger:reasons.append('blocked_io_stop_not_executed')
        if mode=='stop':
            result['expired_candidates_before_request']=expired_candidates
            result['experimental_stop_commands']=1 if performed_stop is not None else 0
        shutil.rmtree(sockdir);result['socket_removed']=not sockdir.exists()
        result["reasons"]=sorted(set(reasons));result["status"]="pass" if not reasons else "refused"
        result["sample_count"]=len(samples)
        if samples:
            result["peaks"]={k:max(s.get(k,0) for s in samples) for k in ("memory_peak","file_cache","anon","wal_bytes","witness_ms")}
            result["peaks"]["source_plus_wal_resident"]=max(s.get("source_resident",0)+s.get("wal_resident",0) for s in samples)
        return result


def main():
    if os.geteuid()!=0 or os.uname().sysname!="Linux": raise RuntimeError("root_linux_required")
    code=Path(__file__).resolve().parent
    case=sys.argv[1]
    if case not in ('produce_copy','produce_stop','validate_source','validate_replica'):raise ValueError('separate_case')
    binding={'run_id':os.environ['LAB_RUN_ID'],'commit':os.environ['LAB_COMMIT']}
    import re
    assert re.fullmatch('[0-9]+',binding['run_id']) and re.fullmatch('[0-9a-f]{40}',binding['commit'])
    root=Path(tempfile.mkdtemp(prefix="sqlite-rsync-fictif-",dir=code))
    out={"schema":2,"scope":"synthetic-only-separated-validation","case":case,"binding":binding,"cache_limit_bytes":BOUND,"phases":[],"production_access":False}
    server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Witness)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    produced=False
    try:
        device=checked(["findmnt","-n","-o","MAJ:MIN","-T",str(root)])
        block=Path("/sys/dev/block",device).resolve()
        if (block/"partition").exists(): device=(block.parent/"dev").read_text().strip()
        if case.startswith('produce_'):
            operation=case.removeprefix('produce_')
            (root/'context.json').write_text(json.dumps({'case':operation,'binding':binding}))
            stages=('handoff_probe','ssh_isolated','build','fixture',operation,'export_source')+(('export_replica',) if operation=='copy' else ())
        else:
            kind=case.removeprefix('validate_')
            inbox=(code/'inbox').resolve(strict=True)
            assert inbox.parent==code and not (code/'inbox').is_symlink()
            expected=os.environ['EXPECTED_MANIFEST'];assert re.fullmatch('[0-9a-f]{64}',expected)
            (root/'import-spec.json').write_text(json.dumps({'inbox':str(inbox),'expected':expected,'binding':binding}))
            stages=('build_helpers','import_'+kind,'verify_'+kind)
        for mode in stages:
            p=phase(root,code,mode,device,server);out["phases"].append(p)
            if p["status"]!="pass": break
        complete=len(out['phases'])==len(stages) and all(x['status']=='pass' for x in out['phases'])
        if complete and case.startswith('produce_'):
            outgoing=code/'outgoing';outgoing.mkdir(exist_ok=False)
            for kind in ('source','replica'):
                origin=root/('export_'+kind)
                if origin.exists():origin.rename(outgoing/kind)
            out['handoff']={p['worker']['kind']:p['worker']['manifest_sha256'] for p in out['phases'] if p['phase'].startswith('export_')}
            produced=True
        out['verdict']='SEPARATED_CASE_PASS' if complete else 'NOT_QUALIFIED'
    except Exception as e:
        out['error']=type(e).__name__;out['verdict']='NOT_QUALIFIED'
    finally:
        server.shutdown();server.server_close();shutil.rmtree(root)
        out['synthetic_directory_removed']=not root.exists()
        if not case.startswith('produce_') and (code/'inbox').exists():
            shutil.rmtree(code/'inbox');out['downloaded_bundle_removed']=not (code/'inbox').exists()
        if produced and out['verdict']=='SEPARATED_CASE_PASS':
            (code/'handoff.json').write_text(json.dumps(out['handoff'],sort_keys=True))
        print('QUALIFICATION_JSON='+json.dumps(out,sort_keys=True),flush=True)
    raise SystemExit(0 if out.get('verdict')=='SEPARATED_CASE_PASS' else 1)


if __name__=="__main__": main()
