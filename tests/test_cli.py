import json

import httpx
import pytest
from typer.testing import CliRunner

from threatpulse import cli
from threatpulse.cves import NVD_URL
from threatpulse.http import HTTP, USER_AGENT

runner = CliRunner()


@pytest.fixture
def cache_env(tmp_path, monkeypatch):
    monkeypatch.setenv("THREATPULSE_CACHE_DIR", str(tmp_path / "feed-cache"))


def test_update_fetches_then_reuses_all_feeds(cache_env, payloads, monkeypatch):
    requested = []

    def serve(request):
        assert request.headers["user-agent"] == USER_AGENT
        url = str(request.url)
        requested.append(url)
        return httpx.Response(200, content=payloads[url])

    monkeypatch.setattr(cli, "HTTP", lambda: HTTP(httpx.MockTransport(serve)))
    result = runner.invoke(cli.app, ["update", "--format", "json"])
    assert result.exit_code == 0, result.output
    assert set(requested) == set(payloads)
    assert {source["status"] for source in json.loads(result.output)["sources"]} == {"downloaded"}
    result = runner.invoke(cli.app, ["update", "--format", "json"])
    assert result.exit_code == 0
    assert len(requested) == len(payloads)
    assert {source["status"] for source in json.loads(result.output)["sources"]} == {"fresh"}

    for indicator, verdict, source in (
        ("1.10.16.1", "malicious", "Spamhaus DROP IPv4"),
        ("2001:678:254::1", "malicious", "Spamhaus DROP IPv6"),
        ("101.32.116.104", "malicious", "Emerging Threats"),
        ("x.BLOCKED.example.test.", "malicious", "CERT.pl"),
        ("https://x.blocked.example.test/path", "malicious", "CERT.pl"),
        ("https://LOGIN.example.test:443/form?session=example#ignored", "malicious", "OpenPhish"),
        ("https://support.example.test/check", "malicious", "PhishTank"),
        ("171.25.193.25", "suspicious", "Tor exit nodes"),
        ("1.117.232.51", "suspicious", "CINS"),
        ("https://login.example.test/different-path", "no data", None),
        ("notblocked.example.test", "no data", None),
    ):
        result = runner.invoke(cli.app, ["check", indicator, "--format", "json"])
        assert result.exit_code == 0, result.output
        report = json.loads(result.output)
        assert report["verdict"] == verdict
        assert [row["source"] for row in report["matches"]] == ([source] if source else [])
        assert {row["status"] for row in report["coverage"]} == {"fresh"}
    assert len(requested) == len(payloads)


def test_missing_cache_and_report_file(cache_env, tmp_path):
    path = tmp_path / "report.md"
    result = runner.invoke(
        cli.app, ["check", "example.org", "--format", "md", "--output", str(path)]
    )
    assert result.exit_code == 0
    assert "**Verdict:** no data" in path.read_text()
    assert "unavailable" in path.read_text()
    result = runner.invoke(cli.app, ["check", "http://", "--format", "json"])
    assert result.exit_code == 2


def test_cves_marks_kev_and_export(cache_env, monkeypatch, payloads, nvd_payload, tmp_path):
    def serve(request):
        url = str(request.url.copy_with(query=None))
        if url == NVD_URL:
            assert request.url.params["keywordSearch"] == "log4j"
            assert request.url.params["startIndex"] == "0"
            return httpx.Response(200, stream=httpx.ByteStream(nvd_payload))
        return httpx.Response(200, content=payloads[url])

    monkeypatch.setattr(cli, "HTTP", lambda: HTTP(httpx.MockTransport(serve)))
    path = tmp_path / "cves.json"
    result = runner.invoke(
        cli.app, ["cves", "--days", "7", "--keyword", "log4j", "--output", str(path)]
    )
    assert result.exit_code == 0, result.output
    report = json.loads(path.read_text())
    assert report["kev_status"] == "fresh"
    item = report["cves"][0]
    assert (item["id"], item["cvss"], item["cvss_version"], item["kev"]) == (
        "CVE-2021-44228",
        10.0,
        "3.1",
        True,
    )


def test_cves_keeps_results_when_kev_unavailable(cache_env, monkeypatch, nvd_payload):
    def serve(request):
        if str(request.url.copy_with(query=None)) == NVD_URL:
            return httpx.Response(200, content=nvd_payload)
        return httpx.Response(403)

    monkeypatch.setattr(cli, "HTTP", lambda: HTTP(httpx.MockTransport(serve)))
    result = runner.invoke(cli.app, ["cves", "--format", "json"])
    assert result.exit_code == 1
    report = json.loads(result.output)
    assert report["kev_status"] == "unavailable"
    assert report["cves"][0]["kev"] is None
