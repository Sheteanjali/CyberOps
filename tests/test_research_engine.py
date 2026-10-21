import unittest
from backend import research_engine as e
class ResearchTests(unittest.TestCase):
 def test_all_experiments(self):
  for name in e.EXPERIMENTS:
   with self.subTest(name=name):
    r=e.run(name,repeats=3)
    self.assertEqual(len(r['baseline_runs']),3)
    self.assertEqual(r['simulation'],'synthetic')
 def test_deterministic(self):
  a=e.run('phishing',parameters={'threshold':.65})
  b=e.run('phishing',parameters={'threshold':.65})
  self.assertEqual(a,b)
 def test_threshold_changes_result(self):
  a=e.run('phishing',parameters={'threshold':.3})
  b=e.run('phishing',parameters={'threshold':.8})
  self.assertNotEqual(a['trial_mean'],b['trial_mean'])
 def test_ransomware_strategy(self):
  a=e.run('ransomware',parameters={'detection_delay':0,'isolation_capacity':8})
  b=e.run('ransomware',parameters={'detection_delay':12,'isolation_capacity':0})
  self.assertLess(a['trial_mean'],b['trial_mean'])
 def test_validation(self):
  with self.assertRaises(ValueError):e.run('phishing',parameters={'threshold':1.4})
  with self.assertRaises(ValueError):e.run('soc',samples=0)
if __name__=='__main__':unittest.main()
