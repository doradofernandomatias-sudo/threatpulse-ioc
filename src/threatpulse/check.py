import re
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address
from urllib.parse import urlsplit, urlunsplit

import idna

Address = IPv4Address | IPv6Address
Network = IPv4Network | IPv6Network
DOMAIN_LABEL = re.compile(r"[a-z0-9_-]{1,63}")


@dataclass(frozen=True)
class Indicator:
    kind: str
    value: str
    host: str


@dataclass
class Index:
    ips: set[Address] = field(default_factory=set)
    networks: list[Network] = field(default_factory=list)
    domains: set[str] = field(default_factory=set)
    urls: set[str] = field(default_factory=set)

    def __bool__(self):
        return bool(self.ips or self.networks or self.domains or self.urls)

    def matches(self, indicator: Indicator) -> bool:
        if indicator.kind == "url" and indicator.value in self.urls:
            return True
        host = indicator.host
        try:
            address = normalize_ip(host)
        except ValueError:
            if host in self.domains:
                return True
            while "." in host:
                _, _, host = host.partition(".")
                if host in self.domains:
                    return True
            return False
        return address in self.ips or any(address in network for network in self.networks)


def normalize_ip(value: str) -> Address:
    if "%" in value:
        raise ValueError("Scoped IP addresses are not supported")
    return ip_address(value)


def normalize_domain(value: str) -> str:
    if value.isascii():
        domain = value.lower()
    else:
        domain = idna.encode(value, uts46=True, transitional=False).decode("ascii")
    domain = domain.removesuffix(".")
    labels = domain.split(".")
    if (
        len(domain) > 253
        or len(labels) < 2
        or labels[-1].isdigit()
        or not all(DOMAIN_LABEL.fullmatch(label) for label in labels)
    ):
        raise ValueError("Invalid domain")
    return domain


def normalize_url(value: str) -> Indicator:
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Expected an HTTP(S) URL")
    try:
        address = normalize_ip(parsed.hostname)
        host = str(address)
        authority = f"[{host}]" if address.version == 6 else host
    except ValueError:
        raw_authority = parsed.netloc.rpartition("@")[2]
        host = authority = normalize_domain(raw_authority.partition(":")[0])
    port = parsed.port
    if port is not None and port != {"http": 80, "https": 443}[parsed.scheme]:
        authority += f":{port}"
    if "@" in parsed.netloc:
        authority = parsed.netloc.rsplit("@", 1)[0] + "@" + authority
    url = urlunsplit((parsed.scheme, authority, parsed.path or "/", parsed.query, ""))
    return Indicator("url", url, host)


def normalize(value: str) -> Indicator:
    value = value.strip()
    if not value or any(ord(char) < 32 or ord(char) == 127 or char.isspace() for char in value):
        raise ValueError("Expected an IP address, domain or HTTP(S) URL without spaces")
    if "://" in value:
        return normalize_url(value)
    try:
        ip = str(normalize_ip(value))
        return Indicator("ip", ip, ip)
    except ValueError:
        domain = normalize_domain(value)
        return Indicator("domain", domain, domain)


def verdict(confidences: list[str]) -> str:
    if "high" in confidences:
        return "malicious"
    if confidences:
        return "suspicious"
    return "no data"
