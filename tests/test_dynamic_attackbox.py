import unittest
from backend import attackbox_engine as a

class DynamicAttackBoxTests(unittest.TestCase):
    def setUp(self):
        self.sid = a.start('malware-investigation')['session_id']
    def tearDown(self):
        a.release(self.sid)
    def run_cmd(self, cmd):
        return a.execute(self.sid, cmd)['output']
    def test_stateful_filesystem(self):
        self.assertEqual(self.run_cmd('mkdir reports'), '')
        self.assertEqual(self.run_cmd('write reports/findings.txt suspicious'), '')
        self.assertEqual(self.run_cmd('append reports/findings.txt process'), '')
        self.assertIn('suspicious\nprocess', self.run_cmd('cat reports/findings.txt'))
        self.assertIn('reports', self.run_cmd('ls'))
        self.assertIn('2 2', self.run_cmd('wc reports/findings.txt'))
        self.assertEqual(len(self.run_cmd('sha256sum reports/findings.txt').split()[0]), 64)
        self.assertIn('file_written', [e['type'] for e in a.events(self.sid)['events']])
    def test_isolation(self):
        other = a.start()['session_id']
        try:
            self.run_cmd('write private.txt only-me')
            self.assertIn('not found', a.execute(other, 'cat private.txt')['output'])
        finally:
            a.release(other)
    def test_reset_and_scenario(self):
        self.assertIn('update-checker', self.run_cmd('ps'))
        self.run_cmd('touch scratch.txt')
        self.run_cmd('reset')
        self.assertIn('not found', self.run_cmd('cat scratch.txt'))
        self.assertIn('suspicious process', self.run_cmd('investigate cases/processes.txt'))
    def test_no_host_execution(self):
        self.assertIn('unsupported', self.run_cmd('python -c "print(1)"'))
        self.assertIn('disabled', self.run_cmd('nmap 8.8.8.8'))
    def test_input_limits(self):
        with self.assertRaises(ValueError):
            a.execute(self.sid, 'a' * 513)
        with self.assertRaises(ValueError):
            a.execute(self.sid, 'echo x\necho y')

if __name__ == '__main__':
    unittest.main()
