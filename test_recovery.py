from pathlib import Path
import ast
import os
import tempfile
import unittest
from unittest.mock import patch
from io_probe import blocked_file_io


class IOProbeTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.proc=self.root/'proc';self.p=self.proc/'42';(self.p/'fd').mkdir(parents=True)
        os.symlink(self.root/'rsync-lab',self.p/'exe')
        self.set_observation('D','folio_wait_bit_common','18 0x3 0x0 0x1000 0x0 0 0 0 0',self.root/'partial.sqlite')
    def tearDown(self):self.tmp.cleanup()
    def set_observation(self,state,wchan,call,target):
        (self.p/'stat').write_text('42 (synthetic) '+state+' '+' '.join(['0']*30))
        (self.p/'wchan').write_text(wchan);(self.p/'syscall').write_text(call)
        f=self.p/'fd'/'3';f.unlink(missing_ok=True);os.symlink(target,f)
    def test_blocked_actual_file_syscall_recognized(self):
        self.assertEqual(blocked_file_io(42,self.root,self.proc)['syscall'],'pwrite64')
    def test_sleep_is_not_file_io(self):
        self.set_observation('S','hrtimer_nanosleep','230 0x3 0 0 0',self.root/'partial.sqlite')
        self.assertIsNone(blocked_file_io(42,self.root,self.proc))
    def test_sigstop_does_not_count(self):
        self.set_observation('T','do_signal_stop','18 0x3 0 0 0',self.root/'partial.sqlite')
        self.assertIsNone(blocked_file_io(42,self.root,self.proc))
    def test_pipe_block_does_not_count(self):
        self.set_observation('D','folio_wait_bit_common','1 0x3 0 0 0',Path('pipe:[99]'))
        self.assertIsNone(blocked_file_io(42,self.root,self.proc))
    def test_unrelated_file_never_selected(self):
        self.set_observation('D','folio_wait_bit_common','18 0x3 0 0 0',self.root/'unrelated')
        self.assertIsNone(blocked_file_io(42,self.root,self.proc))
    def test_missing_task_is_not_evidence(self):
        self.assertIsNone(blocked_file_io(43,self.root,self.proc))
    def test_futex_is_not_io(self):
        self.set_observation('D','futex_wait','202 0x3 0 0 0',self.root/'partial.sqlite')
        self.assertIsNone(blocked_file_io(42,self.root,self.proc))
    def test_journal_commit_wait_on_actual_file_sync(self):
        self.set_observation('D','jbd2_log_wait_commit','75 0x3 0 0 0',self.root/'partial.sqlite')
        self.assertEqual(blocked_file_io(42,self.root,self.proc)['syscall'],'fdatasync')
    def test_state_changes_during_probe_are_rejected(self):
        original=Path.read_text;seen=[0]
        def read(path,*args,**kwargs):
            value=original(path,*args,**kwargs)
            if path==self.p/'stat':
                seen[0]+=1
                if seen[0]>1:value=value.replace(') D ',') R ')
            return value
        with patch.object(Path,'read_text',read):self.assertIsNone(blocked_file_io(42,self.root,self.proc))
    def test_syscall_changes_during_probe_are_rejected(self):
        original=Path.read_text;seen=[0]
        def read(path,*args,**kwargs):
            value=original(path,*args,**kwargs)
            if path==self.p/'syscall':
                seen[0]+=1
                if seen[0]>1:return '230 0x3 0 0 0'
            return value
        with patch.object(Path,'read_text',read):self.assertIsNone(blocked_file_io(42,self.root,self.proc))


if __name__=='__main__':unittest.main()
