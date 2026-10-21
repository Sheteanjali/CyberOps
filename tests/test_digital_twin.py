from backend.services.twin_engine import INITIAL, ACTIONS

def test_simulation_actions_are_allowlisted():
    assert 'isolate' in ACTIONS
    assert 'execute' not in ACTIONS
    assert INITIAL['assets'][1]['compromised'] is True
