"""Read numeric identities and prove stop of only the named synthetic lab unit."""
import os
from pathlib import Path
import re
import subprocess
import time

STOP_SECONDS=3
OBSERVATION_SECONDS=5  # Existing 3 s stop plus up to 2 s to observe cgroup removal.


def identity(pid,tid=None,proc=Path('/proc')):
    pid=int(pid);tid=int(tid if tid is not None else pid)
    try:raw=(proc/str(pid)/'task'/str(tid)/'stat').read_text()
    except FileNotFoundError:return None
    # Never retain or publish comm/command contents. Start ticks disambiguate PID reuse.
    head,tail=raw.rsplit(')',1);fields=tail.split()
    if int(head.split('(',1)[0])!=tid or len(fields)<20:raise ValueError('invalid_task_stat')
    return dict(pid=pid,tid=tid,start_ticks=int(fields[19]),state=fields[0])


def check_identities(known,proc=Path('/proc')):
    rows=[]
    for key in known:
        now=identity(key['pid'],key['tid'],proc)
        status='absent' if now is None else ('same' if now['start_ticks']==key['start_ticks'] else 'reused')
        rows.append(dict(pid=key['pid'],tid=key['tid'],start_ticks=key['start_ticks'],status=status))
    return rows


def group_snapshot(cg):
    try:cg.stat()
    except FileNotFoundError:return dict(present=False,pids=[],tids=[],populated=None,nodes=0)
    nodes=[cg]+sorted(x for x in cg.rglob('*') if x.is_dir())
    if len(nodes)>32:raise RuntimeError('unexpected_cgroup_subtree')
    pids=set();tids=set();populated=0
    try:
        for node in nodes:
            pids.update(int(x) for x in (node/'cgroup.procs').read_text().split())
            tids.update(int(x) for x in (node/'cgroup.threads').read_text().split())
            ev=dict(line.split() for line in (node/'cgroup.events').read_text().splitlines())
            populated=max(populated,int(ev['populated']))
    except FileNotFoundError:
        # A concurrent removal is normal only if the entire unit cgroup disappeared.
        try:cg.stat()
        except FileNotFoundError:return dict(present=False,pids=[],tids=[],populated=None,nodes=0)
        raise
    return dict(present=True,pids=sorted(pids),tids=sorted(tids),populated=populated,nodes=len(nodes))


def show_unit(unit):
    fields=['ActiveState','SubState','Result','MainPID','ExecMainCode','ExecMainStatus',
            'ControlGroup','KillMode','TimeoutStopUSec','SendSIGKILL']
    p=subprocess.run(['systemctl','show',unit]+['--property='+x for x in fields],
                     text=True,capture_output=True,timeout=2,check=False)
    if p.returncode:raise RuntimeError('unit_show_failed')
    data=dict(line.split('=',1) for line in p.stdout.splitlines() if '=' in line)
    if set(data)!=set(fields):raise RuntimeError('unit_show_incomplete')
    return data


def verdict(after,identities,unit,rc,first_gone,stable):
    resources_gone=(not after['present'] and not after['pids'] and not after['tids']
                    and bool(identities) and all(x['status'] in {'absent','reused'} for x in identities))
    reasons=[]
    if not resources_gone or not stable:reasons.append('cleanup_unverified')
    if rc!=0:reasons.append('stop_command_failed')
    if first_gone is None or first_gone>STOP_SECONDS:reasons.append('stop_over_3s_or_unverified')
    if unit.get('ActiveState')!='inactive' or unit.get('Result')!='success':reasons.append('unit_stop_not_clean')
    return dict(resources_gone=resources_gone,cleanup_verified=resources_gone and stable,
                stop_safety_pass=not reasons,reasons=reasons)


def stop_and_prove(unit,cg,known,io_probe=None,expected_io=None,only_if_current=False):
    if not re.fullmatch(r'sqlite-rsync-diagnostic-[0-9]+\.service',unit):raise ValueError('unit_scope')
    if str(cg)!='/sys/fs/cgroup/system.slice/'+unit:raise ValueError('cgroup_scope')
    if only_if_current and (io_probe is None or not expected_io or expected_io.get('state')!='D'):
        raise ValueError('blocked_candidate_required')
    proof=dict(snapshots=[],observation_errors=[])
    remembered={(x['pid'],x['tid'],x['start_ticks']):x for x in known}
    try:
        proof['before_unit']=show_unit(unit);proof['before_group']=group_snapshot(cg)
        props=proof['before_unit']
        proof['stop_controls_unchanged']=(props['KillMode']=='control-group'
                                        and props['TimeoutStopUSec']=='3s' and props['SendSIGKILL']=='yes')
        for pid in proof['before_group']['pids']:
            for task in Path('/proc',str(pid),'task').iterdir():
                x=identity(pid,int(task.name))
                if x:remembered[(x['pid'],x['tid'],x['start_ticks'])]=x
    except Exception as e:
        proof['observation_errors'].append('before_'+type(e).__name__)
        proof['stop_controls_unchanged']=False
    proof['known_identities']=list(remembered.values())
    if io_probe is not None:
        # A broken observer must never prevent the independent stop request.
        try:proof['io_immediately_before_stop']=io_probe()
        except Exception as e:
            proof['io_immediately_before_stop']=None
            proof['observation_errors'].append('io_'+type(e).__name__)
        proof['io_observation_monotonic']=time.monotonic()
        if only_if_current:
            proof['io_at_request_matches_candidate']=proof['io_immediately_before_stop']==expected_io
            # Only a normal expired observation defers the experimental stop.
            # Observer/control errors still issue the independent safety stop
            # and produce a failed qualification. No limits are relaxed.
            if (not proof['io_at_request_matches_candidate'] and
                    not proof['observation_errors'] and proof['stop_controls_unchanged']):
                return None
    started=time.monotonic()
    proof['stop_request_monotonic']=started
    command=subprocess.Popen(['systemctl','stop',unit],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    proof['stop_command_spawned_monotonic']=time.monotonic()
    first_gone=None;consecutive=0;last=dict(present=True,pids=[],tids=[],populated=None,nodes=None);ids=[]
    try:
        while time.monotonic()-started<=OBSERVATION_SECONDS:
            last=group_snapshot(cg);ids=check_identities(proof['known_identities'])
            elapsed=time.monotonic()-started
            gone=not last['present'] and bool(ids) and all(x['status']!='same' for x in ids)
            if gone:
                if first_gone is None:first_gone=elapsed
                consecutive+=1
            else:consecutive=0
            proof['snapshots'].append(dict(elapsed=elapsed,cgroup=last,identities=ids,stop_returncode=command.poll()))
            if consecutive>=2 and command.poll() is not None:break
            time.sleep(.1)
    except Exception as e:
        proof['observation_errors'].append('during_'+type(e).__name__)
    finally:
        # Killing the observer command never targets another service. systemd retains its stop job.
        if command.poll() is None:
            command.kill();command.wait(timeout=1);proof['stop_client_timeout']=True
        else:proof['stop_client_timeout']=False
    proof['stop_returncode']=command.returncode
    try:proof['after_unit']=show_unit(unit)
    except Exception as e:
        proof['after_unit']={};proof['observation_errors'].append('after_'+type(e).__name__)
    proof['after_group']=last
    proof['after_identities']=ids;proof['first_resources_gone_seconds']=first_gone
    proof['observation_seconds']=time.monotonic()-started
    proof.update(verdict(last,ids,proof['after_unit'],command.returncode,first_gone,consecutive>=2))
    if not proof['stop_controls_unchanged']:
        proof['reasons'].append('stop_controls_mismatch');proof['stop_safety_pass']=False
    if proof['observation_errors']:
        proof['reasons'].append('stop_observation_failed');proof['stop_safety_pass']=False;proof['cleanup_verified']=False
    if io_probe is not None and proof.get('io_immediately_before_stop') is None:
        proof['reasons'].append('io_not_blocked_at_stop_request');proof['stop_safety_pass']=False
    return proof
