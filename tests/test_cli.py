import json

import httpx
import pytest
from typer.testing import CliRunner

from threatpulse import cli
from threatpulse.cache import Cache
from threatpulse.cves import NVD_URL
from threatpulse.http import HTTP, USER_AGENT
from threatpulse.sources import IOC_SOURCES

runner = CliRunner()


@pytest.fixture
def cache_env(tmp_path, monkeypatch):
    monkeypatch.setenv("THREATPULSE_CACHE_DIR", str(tmp_path / "feed-cache"))


def test_update_fetches_then_reuses_all_feeds(cache_env, payloads, monkeypatch):
    requested = []

    def serve(request):
        assert request.headers["user-agent"] == USER_AGENT
        assert request.headers["user-agent"].endswith(
            " (+https://github.com/g0xlden/threatpulse-ioc)"
        )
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


@pytest.mark.parametrize("domain", ["xn--e28h.ws", "ab--cd.com"])
def test_ascii_hosts_are_kept_in_domain_and_url_feeds(cache_env, payloads, monkeypatch, domain):
    sources = {source.key: source.url for source in IOC_SOURCES}
    url = f"https://{domain}/login"
    payloads[sources["cert-pl"]] += f"{domain.upper()}.\n".encode("ascii")
    payloads[sources["openphish"]] += f"{url}\n".encode("ascii")

    def serve(request):
        return httpx.Response(200, content=payloads[str(request.url)])

    monkeypatch.setattr(cli, "HTTP", lambda: HTTP(httpx.MockTransport(serve)))
    result = runner.invoke(cli.app, ["update", "--format", "json"])
    assert result.exit_code == 0, result.output

    for indicator, expected in (
        (domain.upper() + ".", {"CERT.pl"}),
        (url, {"CERT.pl", "OpenPhish"}),
    ):
        result = runner.invoke(cli.app, ["check", indicator, "--format", "json"])
        assert result.exit_code == 0, result.output
        report = json.loads(result.output)
        assert report["verdict"] == "malicious"
        assert {row["source"] for row in report["matches"]} == expected


@pytest.mark.parametrize("corruption", ["header", "truncated", "deflate"])
def test_corrupt_phishtank_does_not_abort(cache_env, payloads, monkeypatch, corruption):
    source = next(source for source in IOC_SOURCES if source.key == "phishtank")
    broken = {
        "header": b"not a gzip file",
        "truncated": payloads[source.url][:-8],
        "deflate": b"\x1f\x8b\x08" + b"\x00" * 7 + b"\x07",
    }[corruption]
    payloads[source.url] = broken

    def serve(request):
        return httpx.Response(200, content=payloads[str(request.url)])

    monkeypatch.setattr(cli, "HTTP", lambda: HTTP(httpx.MockTransport(serve)))
    result = runner.invoke(cli.app, ["update", "--format", "json"])
    assert result.exit_code == 1, result.output
    reports = {row["source"]: row for row in json.loads(result.output)["sources"]}
    assert reports.pop("PhishTank") == {
        "source": "PhishTank",
        "status": "unavailable",
        "error": "Feed response did not match the expected format",
    }
    assert len(reports) == len(payloads) - 1
    assert {row["status"] for row in reports.values()} == {"downloaded"}

    raw, _ = Cache().paths(source)
    raw.write_bytes(broken)
    result = runner.invoke(cli.app, ["check", "1.10.16.1", "--format", "json"])
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert report["verdict"] == "malicious"
    assert [row["source"] for row in report["matches"]] == ["Spamhaus DROP IPv4"]
    coverage = {row["source"]: row["status"] for row in report["coverage"]}
    assert coverage["PhishTank"] == "unavailable"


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
