"""Independent numeric collector and fail-closed supervisor of one small lab unit."""
import http.server
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import urllib.request
import preflight
from cache_gate import cache_reasons
from diagnostic_events import MAX_PACKET, Tracker
from reader_metrics import describe
from representative_residency import resident
from stop_evidence import identity, stop_and_prove

MIB=1024**2


class Witness(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200);self.end_headers();self.wfile.write(b'synthetic-ready')
    def log_message(self,*args):pass


class Collector:
    def __init__(self,path,rel):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)
        self.sock.setblocking(False)
        self.sock.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,65536)
        self.sock.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
        self.sock.bind(str(path));os.chmod(path,0o600)
        self.rel=rel;self.tracker=Tracker(legacy_publication=False);self.lock=threading.Lock()
        self.stop=threading.Event();self.errors=[];self.members={};self.events=[];self.identities={}
        self.thread=threading.Thread(target=self.run,daemon=True)
    def run(self):
        try:
            while not self.stop.is_set():
                if not select.select([self.sock],[],[],.05)[0]:continue
                raw,anc,flags,_=self.sock.recvmsg(MAX_PACKET,socket.CMSG_SPACE(12))
                if flags & (socket.MSG_TRUNC|socket.MSG_CTRUNC):raise ValueError('truncated_event')
                creds=[v for level,kind,v in anc if level==socket.SOL_SOCKET and kind==socket.SCM_CREDENTIALS]
                if len(creds)!=1:raise ValueError('credentials_missing')
                pid,uid,gid=struct.unpack('3i',creds[0]);e=json.loads(raw)
                if '0::'+self.rel not in Path('/proc',str(pid),'cgroup').read_text().splitlines():
                    raise ValueError('sender_outside_cgroup')
                key=(pid,e['tid'])
                if key not in self.members:
                    if '0::'+self.rel not in Path('/proc',str(pid),'task',str(e['tid']),'cgroup').read_text().splitlines():
                        raise ValueError('thread_outside_cgroup')
                    self.members[key]=e['role']
                    task_identity=identity(pid,e['tid'])
                    if task_identity is None:raise ValueError('sender_identity_missing')
                    self.identities[key]=task_identity
                received=time.monotonic()
                with self.lock:
                    self.tracker.accept(e,received)
                    record=dict(self.tracker.events[-1],peer_pid=pid)
                    self.events.append(record)
                print('EVENT_JSON='+json.dumps(record,sort_keys=True),flush=True)
        except Exception as e:
            with self.lock:self.errors.append('collector_'+type(e).__name__)
    def close(self):
        self.stop.set();self.thread.join(timeout=2);self.sock.close()
        return not self.thread.is_alive()


def thread_states(collector):
    result=[]
    for (pid,tid),role in list(collector.members.items()):
        p=Path('/proc',str(pid),'task',str(tid))
        try:
            state=next(x for x in (p/'status').read_text().splitlines() if x.startswith('State:')).split()[1]
            wchan=(p/'wchan').read_text().strip()
            if not re.fullmatch(r'[A-Za-z0-9_]+',wchan):wchan='redacted'
            result.append(dict(pid=pid,tid=tid,role=role,state=state,wchan=wchan))
        except FileNotFoundError:result.append(dict(pid=pid,tid=tid,role=role,state='exited'))
    return result


def main():
    if os.geteuid()!=0 or os.uname().sysname!='Linux':raise RuntimeError('linux_root_required')
    code=Path(__file__).resolve().parent
    root=Path(tempfile.mkdtemp(prefix='sqlite-rsync-fictif-',dir=code))
    sockdir=Path(tempfile.mkdtemp(prefix='sqd-'))
    unit='sqlite-rsync-diagnostic-'+str(os.getpid())+'.service'
    rel='/system.slice/'+unit;cg=Path('/sys/fs/cgroup'+rel)
    witness=http.server.ThreadingHTTPServer(('127.0.0.1',0),Witness)
    threading.Thread(target=witness.serve_forever,daemon=True).start()
    out=dict(schema=2,scope='small_synthetic_async_measurements',production_access=False,
             representative_copy=False,rsync_executed=False,reader_disk_measurements=False,reasons=[])
    reasons=out['reasons'];created=False;collector=None;samples=[]
    checked=preflight.command
    try:
        first=preflight.snapshot(root);out['initial']=first
        reasons+=preflight.gate(first,initial=True)
        if reasons:return
        device=checked(['findmnt','-n','-o','MAJ:MIN','-T',str(root)])
        block=Path('/sys/dev/block',device).resolve()
        if (block/'partition').exists():device=(block.parent/'dev').read_text().strip()
        props=['CPUQuota=25%','CPUQuotaPeriodSec=100ms','MemoryMax=402653184','MemorySwapMax=0',
               'TasksMax=16','MemoryAccounting=yes','IOAccounting=yes','CPUAccounting=yes',
               'RuntimeMaxSec=900','TimeoutStopSec=3','LimitFSIZE=2147483648',
               'WorkingDirectory='+str(root),'KillMode=control-group','PrivateNetwork=yes',
               'StandardOutput=null','StandardError=null',
               'IOReadBandwidthMax=/dev/block/'+device+' 8388608',
               'IOWriteBandwidthMax=/dev/block/'+device+' 8388608']
        collector=Collector(sockdir/'events',rel)
        (root/'lease').touch()
        checked(['systemd-run','--quiet','--unit='+unit]+['--property='+p for p in props]
                +['/usr/bin/python3','-B',str(code/'diagnostic_worker.py'),str(root),str(sockdir/'events')])
        created=True
        if checked(['systemctl','show',unit,'--property=ControlGroup','--value'])!=rel:raise RuntimeError('cgroup_path')
        caps={p:(cg/p).read_text().strip() for p in ('cpu.max','memory.max','memory.swap.max','io.max','pids.max')}
        out['caps']=caps;reasons+=preflight.verify_caps(caps,device)
        pids=(cg/'cgroup.procs').read_text().split()
        assert pids,'no_worker'
        for pid in pids:
            assert '0::'+rel in Path('/proc',pid,'cgroup').read_text().splitlines(),'membership'
            line=next(x for x in Path('/proc',pid,'limits').read_text().splitlines() if x.startswith('Max file size'))
            assert line.split()[3:5]==['2147483648','2147483648'],'file_limit'
            assert os.readlink('/proc/'+pid+'/ns/net')!=os.readlink('/proc/self/ns/net'),'private_network'
            interfaces=[x.split(':')[0].strip() for x in Path('/proc',pid,'net/dev').read_text().splitlines()[2:]]
            assert interfaces==['lo'],'isolated_interfaces'
        assert '0::'+rel not in Path('/proc/self/cgroup').read_text().splitlines(),'supervisor_outside'
        out.update(file_limit_bytes=2147483648,network_interfaces=['lo'],supervisor_outside_cgroup=True)
        if reasons:return
        collector.thread.start();(root/'GO').touch()
        started=time.monotonic();previous=first;last_tick=started;last_log=0;cpu_busy=0;slow=0
        while not reasons:
            tick=time.monotonic();(root/'lease').touch()
            s=preflight.snapshot(root);s['elapsed']=tick-started;reasons+=preflight.gate(s,first)
            s['memory_current']=int((cg/'memory.current').read_text());s['memory_peak']=int((cg/'memory.peak').read_text())
            s['memory_events']=preflight.numbers(cg/'memory.events');ms=preflight.numbers(cg/'memory.stat')
            s['anon']=ms['anon'];s['file_cache']=ms['file'];s['file_dirty']=ms.get('file_dirty',0);s['file_writeback']=ms.get('file_writeback',0)
            s['swap_current']=int((cg/'memory.swap.current').read_text())
            s['worker_psi']=preflight.psi(cg/'memory.pressure');s['worker_io_psi']=preflight.psi(cg/'io.pressure')
            s['host_io_psi']=preflight.psi('/proc/pressure/io')
            s['worker_cpu']=preflight.numbers(cg/'cpu.stat');s['worker_io']=(cg/'io.stat').read_text().strip()
            if s['memory_current']>384*MIB or s['swap_current'] or any(s['memory_events'].get(k,0) for k in ('max','oom','oom_kill')):reasons.append('worker_memory_limit')
            if s['worker_psi']['full']['avg10']>0:reasons.append('worker_memory_psi')
            cur=s['cpu_ticks'];prev=previous['cpu_ticks'];total=sum(cur)-sum(prev);idle=(cur[3]+cur[4])-(prev[3]+prev[4])
            s['cpu_nonidle_percent']=100*(total-idle)/total if total else 0
            cpu_busy=cpu_busy+max(.1,tick-last_tick) if s['cpu_nonidle_percent']>80 else 0
            if cpu_busy>15:reasons.append('cpu_busy_15s')
            previous=s;last_tick=tick
            wal=root/'source.sqlite-wal';s['wal_bytes']=wal.stat().st_size if wal.exists() else 0
            if s['wal_bytes']>64*MIB:reasons.append('wal_over_64MiB')
            with collector.lock:
                t=collector.tracker;s['reader']=t.observation(time.monotonic())
                reasons+=t.reasons(time.monotonic())+collector.errors
                active=t.fixture is not None;complete=t.complete
            if active:
                s['source_resident']=resident(root/'source.sqlite');s['wal_resident']=resident(wal)
                reasons+=cache_reasons(s['source_resident'],s['wal_resident'])
            s['threads']=thread_states(collector)
            wtime=time.monotonic()
            with urllib.request.urlopen('http://127.0.0.1:'+str(witness.server_port)+'/synthetic-health',timeout=.3) as r:
                status=r.status;r.read()
            s['witness_ms']=(time.monotonic()-wtime)*1000;s['witness_status']=status
            slow=slow+1 if s['witness_ms']>250 else 0
            if status!=200 or slow>=2:reasons.append('witness_health')
            if s['elapsed']>900:reasons.append('duration')
            s['reasons']=list(reasons);samples.append(s)
            if tick-last_log>.5 or reasons or complete:
                print('SAMPLE_JSON='+json.dumps(s,sort_keys=True),flush=True);last_log=tick
            if complete:break
            if checked(['systemctl','show',unit,'--property=ActiveState','--value'])!='active':
                out['worker_exit_status']=checked(['systemctl','show',unit,'--property=ExecMainStatus','--value'])
                reasons.append('worker_stopped_early');break
            time.sleep(max(0,.1-(time.monotonic()-tick)))
    except Exception as e:reasons.append('supervisor_'+type(e).__name__)
    finally:
        if collector is not None:
            with collector.lock:
                t=collector.tracker;out['last_reader']=t.observation(time.monotonic())
                out['fixture']=t.fixture;out['complete_event_received']=t.complete
                out['channel_errors']=list(collector.errors);out['event_count']=t.seq
                out['members_verified']=[dict(pid=p,tid=tid,role=role) for (p,tid),role in collector.members.items()]
                events=list(t.events)
            out['reader_phases']={}
            for name in ('baseline','load','after'):
                qs=[e for e in events if e['kind']=='query_end' and e['phase']==name]
                out['reader_phases'][name]=describe([e['ms'] for e in qs],qs[-1]['at']-qs[0]['at'] if len(qs)>1 else 0)
            out['publication']=describe([e['ms'] for e in events if e['kind']=='publish_end'],0)
            out['forbidden_reader_files_present']=[name for name in ('reader.json','reader.json.tmp') if (root/name).exists()]
            if out['forbidden_reader_files_present']:reasons.append('reader_disk_measurements_found')
            out['max_channel_delivery_ms']=t.max_lag_ms
            out['writer_completed']=any(e['kind']=='writer_done' and e['bytes']==96*MIB for e in events)
            if not reasons and (not t.complete or not out['writer_completed'] or any(v['queries']<100 for v in out['reader_phases'].values())):reasons.append('incomplete_diagnostic')
        if created:
            try:
                known=list(collector.identities.values()) if collector is not None else []
                proof=stop_and_prove(unit,cg,known);out['stop_proof']=proof
                out['cleanup_verified']=proof['cleanup_verified'];reasons+=proof['reasons']
                # Preserve terminal state in evidence before clearing only this lab marker.
                if proof['resources_gone']:
                    subprocess.run(['systemctl','reset-failed',unit],capture_output=True,check=False)
            except Exception:reasons.append('stop_failed')
        else:out['cleanup_verified']=True
        if collector is not None:
            if collector.thread.ident is not None:
                out['collector_stopped']=collector.close()
                if not out['collector_stopped']:reasons.append('collector_stop_unverified')
            else:collector.sock.close()
        witness.shutdown();witness.server_close()
        if samples:
            out['sample_count']=len(samples);out['last_sample']=samples[-1]
            out['peaks']={k:max(s.get(k,0) for s in samples) for k in ('memory_peak','file_cache','anon','file_dirty','file_writeback','wal_bytes','witness_ms')}
            out['peaks']['source_plus_wal_resident']=max(s.get('source_resident',0)+s.get('wal_resident',0) for s in samples)
            out['minima']={k:min(s[k] for s in samples) for k in ('available_bytes','disk_available_bytes')}
            out['max_memory_full_avg10']=max(max(s['psi']['full']['avg10'],s['worker_psi']['full']['avg10']) for s in samples)
        shutil.rmtree(root);shutil.rmtree(sockdir)
        out['synthetic_directory_removed']=not root.exists();out['socket_directory_removed']=not sockdir.exists()
        out['reasons']=sorted(set(reasons));out['verdict']='SMALL_ASYNC_READER_AND_STOP_PASS' if not reasons else 'DIAGNOSTIC_STOPPED'
        print('DIAGNOSTIC_JSON='+json.dumps(out,sort_keys=True),flush=True)
    return out


if __name__=='__main__':
    result=main()
    raise SystemExit(0 if result and result.get('verdict')=='SMALL_ASYNC_READER_AND_STOP_PASS' else 1)
