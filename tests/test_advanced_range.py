import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from backend import advanced_range_engine as e
class TestAdvancedRange(unittest.TestCase):
 def test_catalog(self):self.assertGreaterEqual(e.catalog()['total_scenarios'],15)
 def test_distinct_modules(self):self.assertGreaterEqual(len({x['module'] for x in e.catalog()['scenarios']}),10)
 def test_evidence_gate(self):
  s=e.start('ransomware-response')['session_id']
  with self.assertRaises(ValueError):e.contain(s,'E1')
  e.inspect(s,'E1');self.assertTrue(e.contain(s,'E1')['status']['events'][0]['contained'])
 def test_reproducible_experiment(self):
  s=e.start('phishing-breach',seed=42)['session_id']
  a=e.experiment(s,repeats=5);b=e.experiment(s,repeats=5)
  self.assertEqual(a['metrics'],b['metrics'])
 def test_controls_change_outcome(self):
  s=e.start('worm-propagation',seed=123)['session_id']
  a=e.experiment(s,{'response_delay':0,'control_effectiveness':1},repeats=10)
  self.assertLess(a['metrics']['residual_impact']['candidate_mean'],a['metrics']['residual_impact']['baseline_mean'])
 def test_report(self):
  s=e.start('cloud-iam')['session_id'];e.inspect(s,'E1');e.decide(s,'E1','reduce_permissions')
  self.assertEqual(e.report(s)['decisions'][0]['action'],'reduce_permissions')
if __name__=='__main__':unittest.main()
