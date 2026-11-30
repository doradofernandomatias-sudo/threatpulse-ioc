import time
from collections.abc import Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import TypeVar

import httpx

from threatpulse import __version__

USER_AGENT = (
    f"ThreatPulse-IOC/{__version__} (+https://github.com/doradofernandomatias-sudo/threatpulse-ioc)"
)
RETRYABLE = {408, 429, 500, 502, 503, 504}
T = TypeVar("T")


class FetchError(Exception):
    pass


class HTTP:
    def __init__(self, transport: httpx.BaseTransport | None = None):
        self.client = httpx.Client(
            headers={"User-Agent": USER_AGENT},
            follow_redirects=True,
            timeout=httpx.Timeout(30, connect=10),
            transport=transport,
        )
        self.next_nvd_request = 0.0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.client.close()

    def get(
        self,
        url: str,
        consume: Callable[[httpx.Response], T],
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str | int] | None = None,
        nvd: bool = False,
    ) -> T:
        for attempt in range(3):
            delay = float(2**attempt)
            if nvd:
                time.sleep(max(0, self.next_nvd_request - time.monotonic()))
                self.next_nvd_request = time.monotonic() + 6.1
            try:
                with self.client.stream("GET", url, headers=headers, params=params) as response:
                    status = response.status_code
                    if status in {200, 304}:
                        return consume(response)
                    failure = f"HTTP {status}"
                    if status not in RETRYABLE:
                        break
                    retry_after = response.headers.get("Retry-After")
                    if retry_after:
                        try:
                            delay = max(delay, retry_delay(retry_after))
                        except (ValueError, TypeError, OverflowError):
                            pass
            except httpx.RequestError as exc:
                failure = type(exc).__name__
            if attempt == 2 or delay > 60:
                break
            time.sleep(delay)
        raise FetchError(failure)


def retry_delay(value: str) -> float:
    if value.isdecimal():
        return float(int(value))
    retry_at = parsedate_to_datetime(value)
    return (retry_at - datetime.now(UTC)).total_seconds()
