from backend.services import siem_engine

def test_siem_ingest(monkeypatch, tmp_path):
    # Use the real service with an isolated SQLite database for tests.
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from backend import database
    engine = create_engine(f'sqlite:///{tmp_path / "siem.db"}', connect_args={'check_same_thread': False})
    monkeypatch.setattr(database, 'engine', engine)
    monkeypatch.setattr(database, 'SessionLocal', sessionmaker(bind=engine, expire_on_commit=False))
    result = siem_engine.ingest({'source': 'test', 'event_type': 'phishing_email'})
    assert result['event']['event_type'] == 'phishing_email'
    assert len(result['alerts']) == 1
