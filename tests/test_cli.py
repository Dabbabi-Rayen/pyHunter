import pytest
from pyhunter.cli import analyze, main


def test_dataset_timeline_order():
    _, alerts = analyze("dataset_v1/lab.pcap", "dataset_v1/auth.log", 2026, "rules")
    assert [a.rule_id for a in alerts] == ["PS-001", "BF-001", "CORR-001"]


def test_cli_prints_all_findings(capsys):
    rc = main(["analyze", "--pcap", "dataset_v1/lab.pcap",
               "--auth", "dataset_v1/auth.log", "--year", "2026"])
    out = capsys.readouterr().out
    assert rc == 0 and "BF-001" in out and "PS-001" in out and "CORR-001" in out


def test_auth_without_year_is_rejected():
    with pytest.raises(SystemExit):
        main(["analyze", "--auth", "dataset_v1/auth.log"])


def test_offline_enrichment_is_explicit(capsys, tmp_path):
    rc = main([
        "analyze", "--auth", "dataset_v1/auth.log", "--year", "2026",
        "--enrich", "--offline", "--cache", str(tmp_path / "vt.json"),
    ])
    out = capsys.readouterr().out
    assert rc == 0 and "IOCs enriched with VirusTotal" in out


def test_offline_requires_enrichment():
    with pytest.raises(SystemExit):
        main(["analyze", "--auth", "dataset_v1/auth.log", "--year", "2026", "--offline"])
