import copy
import json

import httpx
import pytest

from threatpulse.cache import Cache
from threatpulse.check import Index, normalize, verdict
from threatpulse.cves import metric, recent
from threatpulse.http import HTTP, FetchError
from threatpulse.report import Report, markdown
from threatpulse.sources import IOC_SOURCES


def test_refresh_validators_and_stale_fallback(tmp_path, monkeypatch, payloads):
    now = [1000]
    monkeypatch.setattr("threatpulse.cache.time.time", lambda: now[0])
    cache = Cache(tmp_path)
    source = IOC_SOURCES[0]
    responses = [
        httpx.Response(
            200,
            content=payloads[source.url],
            headers={"ETag": '"v1"', "Last-Modified": "Mon, 30 Nov 2026 15:00:00 GMT"},
        ),
        httpx.Response(304),
        httpx.Response(200, content=b"<html>Not a JSON feed</html>"),
    ]
    observed = []

    def serve(request):
        observed.append(request)
        return responses.pop(0)

    with HTTP(httpx.MockTransport(serve)) as http:
        assert cache.refresh(source, http).state == "downloaded"
        assert cache.refresh(source, http).state == "fresh"
        assert len(observed) == 1
        now[0] += source.ttl
        assert cache.refresh(source, http).state == "not modified"
        assert observed[1].headers["if-none-match"] == '"v1"'
        assert observed[1].headers["if-modified-since"] == "Mon, 30 Nov 2026 15:00:00 GMT"
        assert cache.state(source) == "fresh"
        now[0] += source.ttl
        update = cache.refresh(source, http)
    assert update.state == "stale"
    assert update.error == "Feed response did not match the expected format"
    assert cache.read(source).matches(normalize("1.10.16.1"))


def test_nvd_pagination_throttle_and_retry(monkeypatch, nvd_payload):
    page = json.loads(nvd_payload)
    page["totalResults"] = 2
    second = copy.deepcopy(page)
    second["startIndex"] = 1
    cve = second["vulnerabilities"][0]["cve"]
    cve["id"] = "CVE-2026-99999"
    cve["metrics"]["cvssMetricV40"] = [{"cvssData": {"baseScore": 5.6, "version": "4.0"}}]

    clock = [0.0]
    requested = []
    monkeypatch.setattr("threatpulse.http.time.monotonic", lambda: clock[0])
    monkeypatch.setattr(
        "threatpulse.http.time.sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds)
    )

    def serve(request):
        offset = request.url.params["startIndex"]
        requested.append((offset, clock[0]))
        if len(requested) == 2:
            return httpx.Response(429, headers={"Retry-After": "7"})
        return httpx.Response(200, json=page if offset == "0" else second)

    with HTTP(httpx.MockTransport(serve)) as http:
        items = recent(http, 7, None, {"CVE-2021-44228"})
    assert requested == [("0", 0), ("1", 6.1), ("1", 13.1)]
    assert [(item.cvss, item.cvss_version, item.kev) for item in items] == [
        (10.0, "3.1", True),
        (5.6, "4.0", False),
    ]


def test_nvd_rejects_incomplete_page():
    payload = {"vulnerabilities": [], "startIndex": 0, "totalResults": 2}
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=payload))
    with HTTP(transport) as http, pytest.raises(FetchError, match="incomplete"):
        recent(http, 7, None, set())


@pytest.mark.parametrize(("key", "version"), [("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")])
def test_cvss_legacy_fallback(key, version):
    cve = {"metrics": {key: [{"cvssData": {"baseScore": 0, "version": version}}]}}
    assert metric(cve) == (0.0, version)
    assert metric({}) == (None, None)


def test_internationalized_domains_keep_distinct_indicators():
    unicode_name = normalize("faß.de")
    assert unicode_name == normalize("xn--fa-hia.de")
    assert normalize("https://FAẞ.DE.:443/path").value == "https://xn--fa-hia.de/path"
    assert normalize("https://example.ΟΣ/").host == normalize("example.ΟΣ").host

    index = Index(domains={unicode_name.host})
    assert index.matches(normalize("https://www.faß.de/"))
    assert not index.matches(normalize("fass.de"))


def test_verdict_priority_and_markdown_safety():
    assert verdict(["context", "high"]) == "malicious"
    assert verdict(["context"]) == "suspicious"
    assert verdict([]) == "no data"
    body = markdown(Report("cves", tables={"cves": [{"description": "<tag>|**untrusted**"}]}))
    assert "<tag>" not in body
    assert "**untrusted**" not in body
    assert "&#124;" in body
