import gzip
import socket
from pathlib import Path

import pytest

from threatpulse.sources import IOC_SOURCES, KEV

FIXTURES = Path(__file__).parent / "fixtures"
FEED_NAMES = (
    "drop_v4.json",
    "drop_v6.json",
    "openphish.txt",
    "phishtank.json",
    "cert-pl.txt",
    "emerging-threats.txt",
    "cins.txt",
    "tor.txt",
    "kev.json",
)


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def deny(*args, **kwargs):
        raise AssertionError("Tests cannot use the network")

    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket.socket, "connect_ex", deny)
    monkeypatch.setattr(socket, "getaddrinfo", deny)


@pytest.fixture
def payloads():
    result = {}
    for source, filename in zip((*IOC_SOURCES, KEV), FEED_NAMES, strict=True):
        data = (FIXTURES / filename).read_bytes()
        result[source.url] = gzip.compress(data) if source.key == "phishtank" else data
    return result


@pytest.fixture
def nvd_payload():
    return (FIXTURES / "nvd.json").read_bytes()
