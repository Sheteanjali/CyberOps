from backend.research_data_generator import generate_dataset


def test_generator_is_reproducible():
    data1 = generate_dataset(
        incidents=5,
        seed=42,
        noise_alerts=5,
    )

    data2 = generate_dataset(
        incidents=5,
        seed=42,
        noise_alerts=5,
    )

    assert data1 == data2


def test_generator_creates_events():
    data = generate_dataset(
        incidents=5,
        seed=42,
        noise_alerts=5,
    )

    assert len(data) > 0
    assert all("event_id" in item for item in data)
    assert all("timestamp" in item for item in data)


def test_noise_events_have_no_incident():
    data = generate_dataset(
        incidents=5,
        seed=42,
        noise_alerts=10,
    )

    noise = [
        item for item in data
        if item["is_noise"]
    ]

    assert len(noise) == 10

    for item in noise:
        assert item["incident_id"] is None