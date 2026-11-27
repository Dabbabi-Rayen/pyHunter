import json
from pathlib import Path

import pytest

from pyhunter.enrich import VirusTotalEnricher, extract_iocs
from pyhunter.models import Event


def test_extract_iocs_deduplicates_ips_and_dns():
    event = Event(
        ts=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
        source="pcap",
        kind="dns_query",
        src_ip="10.0.0.9",
        dst_ip="10.0.0.2",
        extra={"query": "abc.example.com."},
    )
    assert extract_iocs([event, event]) == ["10.0.0.2", "10.0.0.9", "abc.example.com"]


def test_offline_cache_hit_and_miss(tmp_path: Path):
    cache = tmp_path / "vt.json"
    cache.write_text(json.dumps({
        "example.com": {
            "ioc": "example.com",
            "ioc_type": "domain",
            "status": "ok",
            "source": "virustotal",
            "cached": False,
            "data": {"data": {"id": "example.com"}},
            "error": None,
        }
    }), encoding="utf-8")
    enricher = VirusTotalEnricher(cache_path=str(cache), offline=True)
    assert enricher.enrich("example.com").cached is True
    assert enricher.enrich("missing.example").status == "unavailable"


def test_api_result_is_cached(tmp_path: Path):
    calls = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return b'{"data":{"id":"8.8.8.8"}}'

    def opener(request, timeout):
        calls.append((request.full_url, timeout, request.headers["X-apikey"]))
        return Response()

    enricher = VirusTotalEnricher(
        api_key="test-key", cache_path=str(tmp_path / "vt.json"), opener=opener,
    )
    assert enricher.enrich("8.8.8.8").status == "ok"
    assert enricher.enrich("8.8.8.8").cached is True
    assert len(calls) == 1
    assert json.loads((tmp_path / "vt.json").read_text())["8.8.8.8"]["status"] == "ok"


def test_api_key_required_online(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    with pytest.raises(ValueError, match="VT_API_KEY"):
        VirusTotalEnricher(cache_path=str(tmp_path / "vt.json"))
