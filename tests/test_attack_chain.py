from backend.services.correlation import TACTICS

def test_attack_mapping():
    assert TACTICS['phishing_email'][1] == 'T1566'
    assert TACTICS['login_failed'][1] == 'T1110'
