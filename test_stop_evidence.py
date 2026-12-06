from pathlib import Path
import tempfile
import unittest
from stop_evidence import identity,check_identities,group_snapshot,verdict


class StopEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.empty=dict(present=False,pids=[],tids=[],populated=None,nodes=0)
        self.gone=[dict(pid=10,tid=10,start_ticks=7,status='absent')]
        self.unit=dict(ActiveState='inactive',Result='success')
    def test_complete_stop(self):
        self.assertTrue(verdict(self.empty,self.gone,self.unit,0,.2,True)['stop_safety_pass'])
    def test_inactive_unit_alone_not_proof(self):
        present=dict(self.empty,present=True,pids=[10],tids=[10],populated=1)
        self.assertFalse(verdict(present,self.gone,self.unit,0,.2,True)['cleanup_verified'])
    def test_failed_unit_separate_from_resource_cleanup(self):
        got=verdict(self.empty,self.gone,dict(ActiveState='failed',Result='timeout'),0,.2,True)
        self.assertTrue(got['cleanup_verified']);self.assertFalse(got['stop_safety_pass'])
    def test_empty_but_existing_cgroup_is_not_removed(self):
        self.assertFalse(verdict(dict(self.empty,present=True,populated=0),self.gone,self.unit,0,.2,True)['cleanup_verified'])
    def test_unknown_identities_refused(self):
        self.assertFalse(verdict(self.empty,[],self.unit,0,.2,True)['cleanup_verified'])
    def test_known_task_surviving_refused(self):
        self.assertFalse(verdict(self.empty,[dict(self.gone[0],status='same')],self.unit,0,.2,True)['cleanup_verified'])
    def test_delayed_removal_fails_stop_bound(self):
        got=verdict(self.empty,self.gone,self.unit,0,3.01,True)
        self.assertTrue(got['cleanup_verified']);self.assertIn('stop_over_3s_or_unverified',got['reasons'])
    def test_unstable_observation_refused(self):
        self.assertFalse(verdict(self.empty,self.gone,self.unit,0,.2,False)['cleanup_verified'])
    def test_nonzero_stop_return_refused(self):
        self.assertFalse(verdict(self.empty,self.gone,self.unit,1,.2,True)['stop_safety_pass'])
    def test_pid_reuse_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc=Path(tmp);p=proc/'10'/'task'/'11';p.mkdir(parents=True)
            # stat fields 3..22, including a deliberately awkward comm string.
            (p/'stat').write_text('11 (synthetic ) thread) '+' '.join(['S']+['0']*18+['42']))
            x=identity(10,11,proc);self.assertEqual(x['start_ticks'],42)
            self.assertEqual(check_identities([dict(x,start_ticks=41)],proc)[0]['status'],'reused')
            self.assertEqual(check_identities([x],proc)[0]['status'],'same')
            (p/'stat').unlink();self.assertEqual(check_identities([x],proc)[0]['status'],'absent')
    def test_group_disappearance(self):
        with tempfile.TemporaryDirectory() as tmp:
            cg=Path(tmp)/'unit';self.assertFalse(group_snapshot(cg)['present'])
            cg.mkdir();(cg/'cgroup.procs').write_text('10\n');(cg/'cgroup.threads').write_text('10\n11\n')
            (cg/'cgroup.events').write_text('populated 1\nfrozen 0\n')
            self.assertEqual(group_snapshot(cg)['tids'],[10,11])


if __name__=='__main__':unittest.main()
