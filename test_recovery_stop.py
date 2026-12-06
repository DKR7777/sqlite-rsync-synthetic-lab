from pathlib import Path
import unittest
from unittest.mock import patch, Mock
import recovery_stop as stop


class IndependentStopTests(unittest.TestCase):
    def conditional(self,probe,expected):
        unit='sqlite-rsync-diagnostic-123.service'
        before={'KillMode':'control-group','TimeoutStopUSec':'3s','SendSIGKILL':'yes'}
        after={'ActiveState':'inactive','Result':'success'}
        group={'present':False,'pids':[],'tids':[],'populated':None,'nodes':0}
        known=[{'pid':42,'tid':42,'start_ticks':1}]
        child=Mock();child.poll.return_value=0;child.returncode=0
        with patch.object(stop,'show_unit',side_effect=[before,after]), \
             patch.object(stop,'group_snapshot',return_value=group), \
             patch.object(stop,'check_identities',return_value=[dict(known[0],status='absent')]), \
             patch.object(stop.subprocess,'Popen',return_value=child) as request:
            proof=stop.stop_and_prove(unit,Path('/sys/fs/cgroup/system.slice/'+unit),known,probe,expected,True)
        return proof,request.call_count
    def candidate(self):
        return dict(pid=42,start_ticks=1,state='D',wchan='folio_wait_bit_common',syscall='fdatasync',syscall_number=75,file_role='partial.sqlite')
    def test_expired_candidate_does_not_send_experimental_stop(self):
        proof,calls=self.conditional(lambda:None,self.candidate())
        self.assertIsNone(proof);self.assertEqual(calls,0)
    def test_different_task_does_not_substitute_for_candidate(self):
        expected=self.candidate();changed=dict(expected,pid=43)
        proof,calls=self.conditional(lambda:changed,expected)
        self.assertIsNone(proof);self.assertEqual(calls,0)
    def test_reused_pid_does_not_substitute_for_candidate(self):
        expected=self.candidate();changed=dict(expected,start_ticks=2)
        proof,calls=self.conditional(lambda:changed,expected)
        self.assertIsNone(proof);self.assertEqual(calls,0)
    def test_live_candidate_requests_once_and_retains_immediate_evidence(self):
        expected=self.candidate();proof,calls=self.conditional(lambda:expected,expected)
        self.assertEqual(calls,1);self.assertTrue(proof['io_at_request_matches_candidate'])
        self.assertEqual(proof['io_immediately_before_stop'],expected)
        self.assertTrue(proof['stop_safety_pass'])
        self.assertLessEqual(proof['io_observation_monotonic'],proof['stop_request_monotonic'])
        self.assertLessEqual(proof['stop_request_monotonic'],proof['stop_command_spawned_monotonic'])
    def test_conditional_observer_failure_still_requests_safety_stop(self):
        def faulty():raise PermissionError('synthetic')
        proof,calls=self.conditional(faulty,self.candidate())
        self.assertEqual(calls,1);self.assertFalse(proof['stop_safety_pass'])
        self.assertIn('stop_observation_failed',proof['reasons'])
    def test_io_observer_exception_still_stops_and_refuses_qualification(self):
        unit='sqlite-rsync-diagnostic-123.service'
        before={'KillMode':'control-group','TimeoutStopUSec':'3s','SendSIGKILL':'yes'}
        after={'ActiveState':'inactive','Result':'success'}
        group={'present':False,'pids':[],'tids':[],'populated':None,'nodes':0}
        known=[{'pid':42,'tid':42,'start_ticks':1}]
        child=Mock();child.poll.return_value=0;child.returncode=0
        def faulty_probe():raise PermissionError('synthetic observation failure')
        with patch.object(stop,'show_unit',side_effect=[before,after]), \
             patch.object(stop,'group_snapshot',return_value=group), \
             patch.object(stop,'check_identities',return_value=[dict(known[0],status='absent')]), \
             patch.object(stop.subprocess,'Popen',return_value=child) as request:
            proof=stop.stop_and_prove(unit,Path('/sys/fs/cgroup/system.slice/'+unit),known,faulty_probe)
        self.assertEqual(request.call_args.args[0],['systemctl','stop',unit])
        self.assertFalse(proof['stop_safety_pass'])
        self.assertTrue(proof['resources_gone'])
        self.assertIn('io_PermissionError',proof['observation_errors'])
        self.assertIn('io_not_blocked_at_stop_request',proof['reasons'])


if __name__=='__main__':unittest.main()
