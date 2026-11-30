from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import httpx

from threatpulse.http import HTTP, FetchError

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
METRIC_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


@dataclass
class CVE:
    id: str
    published: str
    cvss: float | None
    cvss_version: str | None
    kev: bool | None
    description: str


def metric(cve: dict) -> tuple[float | None, str | None]:
    metrics = cve.get("metrics", {})
    for key in METRIC_KEYS:
        entries = metrics.get(key, ())
        for entry in sorted(
            entries,
            key=lambda item: (item.get("source") != "nvd@nist.gov", item.get("type") != "Primary"),
        ):
            data = entry.get("cvssData", {})
            score = data.get("baseScore")
            if type(score) in (float, int) and 0 <= score <= 10:
                return float(score), data.get("version")
    return None, None


def recent(http: HTTP, days: int, keyword: str | None, kev: set[str] | None) -> list[CVE]:
    if not 1 <= days <= 120:
        raise ValueError("The publication window must be between 1 and 120 days")
    end = datetime.now(UTC)
    params = {
        "pubStartDate": (end - timedelta(days=days)).isoformat(timespec="milliseconds"),
        "pubEndDate": end.isoformat(timespec="milliseconds"),
        "startIndex": 0,
        "resultsPerPage": 2000,
    }
    if keyword:
        params["keywordSearch"] = keyword

    def consume(response: httpx.Response) -> dict:
        if response.status_code != 200:
            raise FetchError(f"Unexpected HTTP {response.status_code} from NVD")
        response.read()
        return response.json()

    items: dict[str, CVE] = {}
    try:
        while True:
            page = http.get(NVD_URL, consume, params=params, nvd=True)
            rows = page["vulnerabilities"]
            if page["startIndex"] != params["startIndex"]:
                raise ValueError("Unexpected page index")
            for entry in rows:
                cve = entry["cve"]
                score, version = metric(cve)
                cve_id = cve["id"]
                items[cve_id] = CVE(
                    cve_id,
                    cve["published"],
                    score,
                    version,
                    None if kev is None else cve_id in kev,
                    next(
                        (d["value"] for d in cve.get("descriptions", ()) if d["lang"] == "en"), ""
                    ),
                )
            params["startIndex"] += len(rows)
            if params["startIndex"] >= page["totalResults"]:
                break
            if not rows:
                raise ValueError("NVD returned an incomplete page")
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise FetchError("NVD returned an invalid or incomplete response") from exc

    return sorted(
        items.values(), key=lambda cve: (-cve.cvss if cve.cvss is not None else 1, cve.id)
    )
