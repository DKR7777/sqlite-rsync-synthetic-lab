"""Observe an actual file I/O syscall on a lab rsync task, never simulate with sleep."""
import os
from pathlib import Path
import re

SYSCALLS={0:'read',1:'write',17:'pread64',18:'pwrite64',74:'fsync',75:'fdatasync',77:'ftruncate'}


def blocked_file_io(pid,root,proc=Path('/proc')):
    base=proc/str(pid)
    try:
        if os.readlink(base/'exe')!=str(root/'rsync-lab'):return None
        stat=(base/'stat').read_text().rsplit(')',1)[1].split()
        if stat[0]!='D':return None
        wchan=(base/'wchan').read_text().strip()
        if not re.search(r'folio|page|io_schedule|blk|balance_dirty|wb_wait|jbd2_log_wait_commit|rq_qos_wait|throtl',wchan):return None
        call=(base/'syscall').read_text().split();number=int(call[0]);fd=int(call[1],0)
        if number not in SYSCALLS:return None
        path=os.readlink(base/'fd'/str(fd))
        allowed={str(root/n):n for n in ('source.sqlite','source.sqlite-wal','replica.sqlite','replica.sqlite-journal','replica.sqlite-wal','partial.sqlite','partial.sqlite-journal','partial.sqlite-wal')}
        if path not in allowed:return None
        # /proc reads are not atomic. Reject a sample that changes during the
        # observation; do not retain syscall arguments or pointer values.
        again=(base/'stat').read_text().rsplit(')',1)[1].split()
        if again[0]!='D' or again[19]!=stat[19]:return None
        if (base/'wchan').read_text().strip()!=wchan:return None
        if (base/'syscall').read_text().split()!=call:return None
        if os.readlink(base/'fd'/str(fd))!=path:return None
        return dict(pid=int(pid),start_ticks=int(stat[19]),state='D',wchan=wchan,syscall_number=number,syscall=SYSCALLS[number],file_role=allowed[path])
    except (FileNotFoundError,ProcessLookupError,ValueError,IndexError):return None


def group_blocked_io(cg,root):
    for pid in (cg/'cgroup.procs').read_text().split():
        observed=blocked_file_io(pid,root)
        if observed:return observed
    return None
