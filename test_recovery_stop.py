from pathlib import Path
import unittest
from unittest.mock import patch, Mock
import recovery_stop as stop


class IndependentStopTests(unittest.TestCase):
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
