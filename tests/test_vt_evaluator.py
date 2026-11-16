"""
tests/test_vt_evaluator.py
==========================
Unit tests for scripts/vt_evaluator.py mocking VirusTotal v3 REST API responses.
"""

import json
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest
from scripts.vt_evaluator import (
    compute_sha256,
    VirusTotalEvaluator,
    plot_vt_comparison,
    run_vt_evaluation_from_testbed,
)


def test_compute_sha256(tmp_path):
    import hashlib
    f = tmp_path / "sample.txt"
    content = b"hello cdr"
    f.write_bytes(content)
    expected = hashlib.sha256(content).hexdigest()
    assert compute_sha256(f) == expected


def test_vt_evaluator_missing_key():
    with patch.dict("os.environ", {}, clear=True):
        with pytest.raises(ValueError, match="VirusTotal API Key missing"):
            VirusTotalEvaluator(api_key=None)


def test_vt_evaluator_hash_cache_hit(tmp_path):
    cache_file = tmp_path / "vt_cache.json"
    dummy_hash = "a" * 64
    cache_file.write_text(json.dumps({
        dummy_hash: {
            "malicious": 42,
            "suspicious": 1,
            "undetected": 20,
            "harmless": 0,
            "total": 63,
            "timestamp": "2026-11-11T00:00:00Z"
        }
    }))

    evaluator = VirusTotalEvaluator(api_key="fake_key", cache_path=cache_file)
    res = evaluator.get_file_report_by_hash(dummy_hash)

    assert res is not None
    assert res["malicious"] == 42
    assert res["total"] == 63


@patch("scripts.vt_evaluator.requests.get")
def test_vt_evaluator_hash_api_lookup(mock_get, tmp_path):
    cache_file = tmp_path / "vt_cache.json"
    evaluator = VirusTotalEvaluator(api_key="fake_key", cache_path=cache_file)

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 35,
                    "suspicious": 2,
                    "undetected": 25,
                    "harmless": 1
                }
            }
        }
    }
    mock_get.return_value = mock_resp

    test_hash = "b" * 64
    res = evaluator.get_file_report_by_hash(test_hash)

    assert res is not None
    assert res["malicious"] == 35
    assert res["total"] == 63

    # Check that it saved to local cache
    assert test_hash in evaluator.cache
    assert cache_file.exists()


def test_plot_vt_comparison(tmp_path):
    results = [
        {
            "sample_name": "exploit_sample_1.xlsx",
            "vt_before_malicious": 40,
            "vt_after_malicious": 0
        },
        {
            "sample_name": "malicious_launch.pdf",
            "vt_before_malicious": 35,
            "vt_after_malicious": 1
        }
    ]
    plot_path = tmp_path / "test_plot.png"
    plot_vt_comparison(results, plot_path)

    assert plot_path.exists()
    assert plot_path.stat().st_size > 1000


def test_vt_evaluator_placeholder_key():
    with pytest.raises(ValueError, match="VirusTotal API Key missing or set to placeholder"):
        VirusTotalEvaluator(api_key="your_virustotal_api_key_here")


def test_vt_evaluator_401_permission_error(tmp_path):
    cache_file = tmp_path / "vt_cache.json"
    evaluator = VirusTotalEvaluator(api_key="invalid_dummy_key", cache_path=cache_file)

    mock_resp = MagicMock()
    mock_resp.status_code = 401
    mock_resp.text = '{"error": {"code": "WrongCredentialsError", "message": "Wrong API key"}}'

    with patch("requests.get", return_value=mock_resp):
        with pytest.raises(PermissionError, match="WrongCredentialsError"):
            evaluator.get_file_report_by_hash("b" * 64)
