"""Synthetic-only rsync over private SSH; no production address or credential."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from build import build
import representative_worker as representative
from representative_residency import evict,resident
from diagnostic_worker import read_queries
from diagnostic_events import Emitter,safe_emit

ROOT=Path(sys.argv[2]).resolve() if len(sys.argv)>2 else None
CODE=Path(__file__).resolve().parent
OWNER=None
SSH_DIAGNOSTIC=set()
MIB=1024**2


def put(name,value):
    p=ROOT/name;tmp=p.with_name(p.name+'.tmp');tmp.write_text(json.dumps(value,sort_keys=True));tmp.replace(p)


def state(stage,active=False):put('state.json',dict(stage=stage,cache_active=active))


def stats():
    return {n:{k:getattr((ROOT/n).stat(),k) for k in ('st_size','st_mtime_ns','st_ctime_ns')}
            for n in ('source.sqlite','source.sqlite-wal')}


def fixture(small=False):
    global OWNER
    representative.ROOT=ROOT
    if small:representative.TARGET=16*MIB
    meta=representative.fixture()
    OWNER=sqlite3.connect(ROOT/'source.sqlite')
    OWNER.executescript('PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; PRAGMA cache_size=-1024; PRAGMA mmap_size=0; PRAGMA synchronous=FULL')
    # 32 committed synthetic generations, final values identical to generation 4.
    for index in range(32):representative.update(OWNER,index%4+1)
    evict(ROOT/'source.sqlite');evict(ROOT/'source.sqlite-wal')
    assert 32*MIB <= (ROOT/'source.sqlite-wal').stat().st_size < 40*MIB
    meta['source_metadata']=stats();meta['wal_commits']=32;meta['final_generation']=4
    put('fixture.json',meta)
    # Deliberately keep this connection alive until the lab unit is stopped.
    return meta


def prepare_ssh(isolated=True):
    for exe in ('/usr/bin/ssh','/usr/bin/ssh-keygen','/usr/sbin/sshd'):
        if not Path(exe).is_file():raise RuntimeError('ssh_prerequisite_missing')
    for name in ('host','client'):
        # Reuse only the ephemeral pair generated in this fresh synthetic directory
        # by the prerequisite phase; never consult a user's SSH directory.
        if (ROOT/name).exists() and (ROOT/(name+'.pub')).exists():continue
        r=subprocess.run(['/usr/bin/ssh-keygen','-q','-t','ed25519','-N','','-C','synthetic-lab-only','-f',str(ROOT/name)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
        if r.returncode:raise RuntimeError('ephemeral_lab_key_generation')
    hosttype,hostpub,*_= (ROOT/'host.pub').read_text().split()
    (ROOT/'known').write_text('[127.0.0.1]:22222 '+hosttype+' '+hostpub+'\n')
    (ROOT/'client.conf').write_text('\n'.join([
        'Host lab',' HostName 127.0.0.1',' Port 22222',' User root',
        ' IdentityFile '+str(ROOT/'client'),' UserKnownHostsFile '+str(ROOT/'known'),
        ' StrictHostKeyChecking yes',' IdentitiesOnly yes',' BatchMode yes',
        ' UpdateHostKeys no',' ForwardAgent no',' ClearAllForwardings yes',
        ' PermitLocalCommand no',' ConnectTimeout 5',' LogLevel ERROR',' Compression no'])+'\n')
    authorization=(['AuthorizedKeysFile none','AuthorizedKeysCommand /usr/bin/cat '+str(ROOT/'client.pub'),'AuthorizedKeysCommandUser root'] if isolated else ['AuthorizedKeysFile '+str(ROOT/'client.pub')])
    (ROOT/'sshd.conf').write_text('\n'.join([
        'Port 22222','ListenAddress 127.0.0.1','HostKey '+str(ROOT/'host'),
        'PidFile '+str(ROOT/'sshd.pid'),*authorization,
        'PasswordAuthentication no','KbdInteractiveAuthentication no','UsePAM no',
        'PermitRootLogin prohibit-password','AuthenticationMethods publickey',
        'AllowUsers root','PermitTTY no','AllowTcpForwarding no','AllowAgentForwarding no',
        'UseDNS no','PrintMotd no','LogLevel VERBOSE'])+'\n')
    runtime=Path('/run/sshd')
    if not runtime.exists():runtime.mkdir(mode=0o755)
    origin=ROOT/'origin-run';client=ROOT/'ssh-run'
    origin.write_text('#!/bin/sh\nexec /usr/bin/env LD_PRELOAD='+shlex.quote(str(ROOT/'cache_shim.so'))+
                     ' SYNTHETIC_SOURCE='+shlex.quote(str(ROOT/'source.sqlite'))+
                     ' SYNTHETIC_COUNTERS='+shlex.quote(str(ROOT/'source-counters.jsonl'))+
                     ' '+shlex.quote(str(ROOT/'rsync-lab'))+' "$@"\n')
    client.write_text('#!/bin/sh\nexec /usr/bin/ssh -F '+shlex.quote(str(ROOT/'client.conf'))+' "$@"\n')
    origin.chmod(0o700);client.chmod(0o700)
    p=subprocess.Popen(['/usr/sbin/sshd','-D','-e','-f',str(ROOT/'sshd.conf')],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    def classify():
        allowed={'account is locked':'account_locked','bad ownership or modes':'unsafe_authorized_key_path',
                 'Accepted publickey':'publickey_accepted','Failed publickey':'publickey_rejected',
                 'Could not open user':'authorized_file_unreadable','not allowed because':'account_not_allowed'}
        for _ in range(128):
            line=p.stderr.readline(4096)
            if not line:break
            for pattern,code in allowed.items():
                if pattern.encode() in line:SSH_DIAGNOSTIC.add(code)
            # Raw lines, fingerprints and authentication material are never saved or printed.
    threading.Thread(target=classify,daemon=True).start()
    deadline=time.monotonic()+5
    while True:
        if p.poll() is not None:raise RuntimeError('sshd_start_failed')
        try:
            with socket.create_connection(('127.0.0.1',22222),timeout=.1):break
        except OSError:
            if time.monotonic()>deadline:raise RuntimeError('sshd_start_timeout')
            time.sleep(.05)
    return p


def transfer(mode,sockpath):
    global OWNER
    state('before_initial_sqlite_access',True)
    meta=json.loads((ROOT/'fixture.json').read_text())
    assert stats()==meta['source_metadata'],'source_changed_before_copy'
    OWNER=sqlite3.connect('file:'+str(ROOT/'source.sqlite')+'?mode=ro',uri=True)
    OWNER.executescript('PRAGMA query_only=ON; PRAGMA cache_size=-1024; PRAGMA mmap_size=0')
    assert OWNER.execute('SELECT generation FROM meta').fetchone()==(4,)
    emitter=Emitter(sockpath)
    def emit(role,kind,**fields):return safe_emit(emitter,role,kind,**fields)
    emit('control','hello');emit('control','fixture',bytes=meta['source_bytes'],rows=meta['padding_rows'],wal=meta['source_metadata']['source.sqlite-wal']['st_size'])
    server=prepare_ssh()
    handshake=subprocess.run([str(ROOT/'ssh-run'),'lab','true'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
    if handshake.returncode:raise RuntimeError('private_ssh_authentication_failed')
    phase=['baseline'];stop=threading.Event()
    def reader():
        try:
            c=sqlite3.connect('file:'+str(ROOT/'source.sqlite')+'?mode=ro',uri=True,timeout=.25)
            read_queries(c,meta['padding_rows'],phase,stop,emit);c.close()
        except Exception:emit('reader','error');os._exit(91)
    state('reader_baseline',True);emit('control','phase',phase='baseline')
    rt=threading.Thread(target=reader);rt.start();time.sleep(15)
    phase[0]='load';state('ssh_copy',True);emit('control','phase',phase='load')
    target=ROOT/('replica.sqlite' if mode=='copy' else 'partial.sqlite')
    replica_env=dict(os.environ,LD_PRELOAD=str(ROOT/'replica_cache.so'),SYNTHETIC_REPLICA=str(target),REPLICA_COUNTERS=str(ROOT/'replica-counters.jsonl'))
    started=time.monotonic()
    p=subprocess.Popen([str(ROOT/'rsync-lab'),'lab:'+str(ROOT/'source.sqlite'),str(target),
                        '--ssh',str(ROOT/'ssh-run'),'--exe',str(ROOT/'origin-run')],
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=replica_env)
    put('transfer-pid.json',dict(pid=p.pid,sshd_pid=server.pid,transport='openssh_private_loopback',mode=mode))
    rc=p.wait(timeout=650)
    if rc!=0:raise RuntimeError('rsync_nonzero')
    if mode=='stop':raise RuntimeError('no_blocked_io_stop_before_completion')
    duration=time.monotonic()-started
    phase[0]='after';state('reader_after',True);emit('control','phase',phase='after');time.sleep(15)
    stop.set();rt.join(timeout=3)
    assert not rt.is_alive(),'reader_stop'
    assert stats()==meta['source_metadata'],'source_metadata_changed'
    counts=[json.loads(line) for line in (ROOT/'source-counters.jsonl').read_text().splitlines()]
    replica_counts=[json.loads(line) for line in (ROOT/'replica-counters.jsonl').read_text().splitlines()]
    put('transfer-evidence.json',dict(seconds=duration,returncode=rc,source_counters=counts,replica_counters=replica_counts,source_metadata_unchanged=True,replica_bytes=target.stat().st_size))
    # sqlite3_rsync omits its lock-byte page; byte totals are not a physical
    # file-coverage proof. Complete logical content is verified in a dedicated validation job.
    from transfer_accounting import check
    check(counts,replica_counts)
    emit('control','phase',phase='done');emit('control','complete')
    return dict(replica_counters=replica_counts,seconds=duration,source_metadata_unchanged=True,source_counters=counts,transport='openssh_private_loopback',replica_bytes=target.stat().st_size)


def verify_separate(kind):
    names=json.loads((ROOT/'validation-metadata.json').read_text())
    def current():
        return {n:{k:getattr((ROOT/n).stat(),k) for k in ('st_size','st_mtime_ns','st_ctime_ns')} for n in names}
    assert current()==names,'imported_metadata_changed_before_validation'
    state(kind+'_integrity_and_full_content',True)
    # Dedicated monitored unit: same RuntimeMaxSec=900; no old combined
    # 400/600-second subprocess deadline and no concurrent validation unit.
    counters=ROOT/('verify-counters.jsonl' if kind=='source' else 'verify-replica-counters.jsonl')
    if kind=='source':
        env=dict(os.environ,LD_PRELOAD=str(ROOT/'cache_shim.so'),SYNTHETIC_SOURCE=str(ROOT/'source.sqlite'),SYNTHETIC_COUNTERS=str(counters))
    else:
        env=dict(os.environ,LD_PRELOAD=str(ROOT/'replica_cache.so'),SYNTHETIC_REPLICA=str(ROOT/'replica.sqlite'),REPLICA_COUNTERS=str(counters))
    started=time.monotonic()
    child=subprocess.run(['/usr/bin/python3','-B',str(CODE/'recovery_verify.py'),str(ROOT),kind],env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    assert child.returncode==0,'full_validation_failed'
    checked=json.loads(child.stdout)
    assert current()==names,'validation_changed_file_metadata'
    counts=[json.loads(line) for line in counters.read_text().splitlines()]
    assert sum(x['read_bytes'] for x in counts)>0,'validation_instrumentation_missing'
    assert all(x.get('advice_errors',0)==0 and x.get('failures',0)==0 for x in counts),'validation_cache_advice_failed'
    return dict(validation=checked,file_metadata_unchanged=True,independent_unit=True,
                seconds=time.monotonic()-started,counters=counts,validation_kind=kind)


def handoff_probe():
    import shutil
    from synthetic_handoff import pack,unpack,pace
    state('handoff_probe_byte_patterns',True)
    # 128 MiB of explicitly fictitious byte patterns, not a SQLite integrity
    # fixture. Tests the newly introduced export/import cache path only.
    for name,size in [('source.sqlite',96*MIB),('source.sqlite-wal',32*MIB)]:
        started=time.monotonic();total=0
        block=b'FICTITIOUS-HANDOFF-CACHE-PROBE-ONLY'.ljust(1024,b'.')*1024
        with (ROOT/name).open('xb',buffering=0) as f:
            while total<size:
                f.write(block);total+=len(block);os.fsync(f.fileno())
                os.posix_fadvise(f.fileno(),0,0,os.POSIX_FADV_DONTNEED);pace(total,started)
    put('fixture.json',dict(final_generation=4,wal_commits=32,probe_only=True))
    context=dict(probe_only=True)
    exported=pack(ROOT,'source','copy',context)
    dest=ROOT/'sqlite-rsync-fictif-probe-import';dest.mkdir()
    imported=unpack(dest,ROOT/'export_source',exported['manifest_sha256'],'source',context)
    shutil.rmtree(dest);shutil.rmtree(ROOT/'export_source')
    for name in ('source.sqlite','source.sqlite-wal','fixture.json'):(ROOT/name).unlink()
    return dict(probe_only=True,sqlite_integrity_claimed=False,main_bytes=96*MIB,wal_bytes=32*MIB,
                exact_digest_roundtrip=True,temporary_probe_removed=True,exported_files=exported['files'])


def main():
    mode=sys.argv[1];result=dict(mode=mode,status='failed')
    assert ROOT.name.startswith('sqlite-rsync-fictif-')
    def watchdog():
        while True:
            try:
                if time.time()-(ROOT/'lease').stat().st_mtime>3:os._exit(97)
            except FileNotFoundError:os._exit(98)
            time.sleep(.2)
    threading.Thread(target=watchdog,daemon=True).start()
    deadline=time.monotonic()+15
    while not (ROOT/'GO').exists():
        if time.monotonic()>deadline:os._exit(96)
        time.sleep(.05)
    try:
        if mode in ('copy','stop','export_source','verify_source'):
            result['source_mounts_readonly']=all(os.statvfs(ROOT/n).f_flag & os.ST_RDONLY for n in ('source.sqlite','source.sqlite-wal'))
            if not result['source_mounts_readonly']:raise RuntimeError('source_readonly_mount_unverified')
            put('source-protection.json',dict(main_readonly=True,wal_readonly=True,checked_before_sql=True))
        if mode=='handoff_probe':result.update(handoff_probe())
        elif mode=='build':state('build');result.update(build(ROOT,CODE))
        elif mode=='build_observer':
            state('build_observer')
            r=subprocess.run(['cc','-O2','-shared','-fPIC',str(CODE/'opening_probe.c'),'-ldl','-o',str(ROOT/'opening_probe.so')],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
            if r.returncode:raise RuntimeError('observer_compile_failed')
            result['observer_sha256']=hashlib.sha256((ROOT/'opening_probe.so').read_bytes()).hexdigest()
        elif mode=='fixture_open':result.update(fixture(small=True))
        elif mode=='opening':
            import opening_worker
            state('opening_observed_from_start',True);result.update(opening_worker.measure(ROOT))
        elif mode=='fixture':result.update(fixture())
        elif mode in ('copy','stop'):result.update(transfer(mode,sys.argv[3]))
        elif mode in ('ssh_original','ssh_isolated'):
            state('ssh_prerequisite_check');prepare_ssh(mode=='ssh_isolated')
            r=subprocess.run([str(ROOT/'ssh-run'),'lab','true'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
            result['authentication_returncode']=r.returncode
            if r.returncode:raise RuntimeError('private_ssh_authentication_failed')
        elif mode in ('verify_source','verify_replica'):
            if mode=='verify_replica':
                assert os.statvfs(ROOT/'replica.sqlite').f_flag & os.ST_RDONLY,'replica_readonly_mount_unverified'
            result.update(verify_separate(mode.removeprefix('verify_')))
        elif mode=='build_helpers':
            for name in ('cache_shim','replica_cache'):
                r=subprocess.run(['cc','-O2','-shared','-fPIC',str(CODE/(name+'.c')),'-ldl','-o',str(ROOT/(name+'.so'))],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
                if r.returncode:raise RuntimeError('helper_compile_failed')
            result['helpers_compiled']=True
        elif mode.startswith('export_'):
            from synthetic_handoff import pack
            kind=mode.removeprefix('export_');context=json.loads((ROOT/'context.json').read_text())
            state(mode,True)
            if kind=='source':assert stats()==json.loads((ROOT/'fixture.json').read_text())['source_metadata'],'source_metadata_changed'
            result.update(pack(ROOT,kind,context['case'],context['binding']))
        elif mode.startswith('import_'):
            from synthetic_handoff import unpack
            spec=json.loads((ROOT/'import-spec.json').read_text());state(mode,True)
            result.update(unpack(ROOT,Path(spec['inbox']),spec['expected'],mode.removeprefix('import_'),spec['binding']))
        else:raise RuntimeError('unknown_mode')
        result['status']='pass'
    except Exception as e:
        import re
        result['error']=str(e) if re.fullmatch('[a-z0-9_]+',str(e)) else type(e).__name__
    result['ssh_diagnostic']=sorted(SSH_DIAGNOSTIC)
    put(mode+'-result.json',result)
    time.sleep(20)


if __name__=='__main__':main()
