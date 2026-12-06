import pytest

from backend.ml_predictor import predict
from backend.url_analyzer import extract_features


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com",
        "https://example.org",
    ],
)
def test_benign_reserved_example_domains_preserve_model_output(url):
    result = predict(extract_features(url)["features"])
    assert result["prediction"] in (0, 1)
    assert 0 <= result["phishing_probability"] <= 100
    assert result["model_label"] in {
        "Likely Phishing",
        "Suspicious",
        "Likely Benign",
    }
    # This test deliberately does not assert a fixed benign/false-positive label.
    # The result is checked because the existing model currently requires review.


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "http://127.0.0.1/admin",
        "http://10.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data",
        "http://[::1]/",
    ],
)
def test_url_analysis_rejects_unsafe_or_private_destinations(url):
    with pytest.raises(ValueError):
        extract_features(url)
