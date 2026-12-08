"""Zero-dependency Python client and middleware for ipapi.is."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
import gzip
import ipaddress
import json
import os
import re
import threading
import time
from typing import Any, Iterable, Mapping, Sequence
import urllib.error
import urllib.request

DEFAULT_API = "https://api.ipapi.is/"
BULK_LIMIT = 1000
DEFAULT_BLOCK: tuple[str, ...] = ("vpn", "proxy", "tor")

FLAGS: dict[str, str] = {
    "vpn": "is_vpn",
    "proxy": "is_proxy",
    "tor": "is_tor",
    "datacenter": "is_datacenter",
    "abuser": "is_abuser",
    "crawler": "is_crawler",
    "mobile": "is_mobile",
    "satellite": "is_satellite",
}

_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_TOKEN_RE = re.compile(r"\[([0-9a-fA-F:.]+)\]|([0-9a-fA-F:.]{3,45})")
_V4_PORT_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):\d+$")


class IpapiError(Exception):
    """Error returned by the ipapi.is API."""

    def __init__(self, message: str, *, status: int | None = None, code: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


@dataclass
class Verdict:
    """Result of Client.check()."""

    ip: str
    blocked: bool
    reasons: list[str] = field(default_factory=list)
    vpn: str | None = None
    datacenter: str | None = None
    egress_service: dict[str, Any] | None = None
    warnings: list[str] = field(default_factory=list)
    data: dict[str, Any] | None = None
    private: bool = False
    error: str | None = None


def normalize(ip: str | None) -> str:
    """Trim whitespace and unwrap IPv4-mapped IPv6 addresses (::ffff:a.b.c.d)."""
    s = str(ip or "").strip()
    if s.lower().startswith("::ffff:"):
        tail = s[7:]
        try:
            if isinstance(ipaddress.ip_address(tail), ipaddress.IPv4Address):
                return tail
        except ValueError:
            pass
    return s


def is_private(ip: str | None) -> bool:
    """Return True for private, loopback, link-local, CGNAT, or unspecified IPs."""
    addr = normalize(ip)
    if not addr:
        return True
    try:
        parsed = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if isinstance(parsed, ipaddress.IPv4Address) and parsed in _CGNAT:
        return True
    return bool(parsed.is_private or parsed.is_loopback or parsed.is_link_local or parsed.is_unspecified or parsed.is_multicast)


def extract_ips(text: str) -> tuple[list[str], list[str]]:
    """Extract unique IPv4/IPv6 addresses from arbitrary log text -> (public_ips, private_ips)."""
    seen: set[str] = set()
    public_ips: list[str] = []
    private_ips: list[str] = []
    for match in _TOKEN_RE.finditer(text or ""):
        tok = (match.group(1) or match.group(2) or "").strip(".")
        if not tok:
            continue
        m_port = _V4_PORT_RE.match(tok)
        if m_port:
            tok = m_port.group(1)
        tok = normalize(tok)
        try:
            ipaddress.ip_address(tok)
        except ValueError:
            continue
        if tok in seen:
            continue
        seen.add(tok)
        if is_private(tok):
            private_ips.append(tok)
        else:
            public_ips.append(tok)
    return public_ips, private_ips


def _false_positive_warnings(data: Mapping[str, Any]) -> list[str]:
    warnings: list[str] = []
    if data.get("is_mobile"):
        warnings.append("Mobile CGNAT IP: shared by many legitimate users — avoid hard IP bans.")
    if data.get("is_satellite"):
        warnings.append("Satellite ISP (shared CGNAT; geolocation points to ground gateway).")
    egress = data.get("egress_service")
    if isinstance(egress, Mapping):
        if egress.get("type") == "secure_web_gateway":
            warnings.append(f"Corporate Secure Web Gateway ({egress.get('provider')}): legitimate enterprise traffic.")
        elif egress.get("type") == "private_relay":
            warnings.append(f"Privacy relay ({egress.get('provider')}): consider challenge instead of hard block.")
    if data.get("is_anycast"):
        warnings.append("Anycast prefix: location.accuracy is VERY_LOW.")
    if isinstance(data.get("is_crawler"), str):
        warnings.append(f"Known crawler/bot: {data['is_crawler']}.")
    return warnings


class Client:
    """Thread-safe, caching client for https://api.ipapi.is/ (or self-hosted ipapid)."""

    def __init__(
        self,
        key: str | None = None,
        *,
        base_url: str | None = None,
        timeout: float = 2.0,
        cache_ttl: float = 6 * 3600.0,
        cache_size: int = 10000,
    ) -> None:
        self.key = os.environ.get("IPAPI_KEY", "") if key is None else key
        raw_url = base_url or os.environ.get("IPAPI_BASE_URL") or DEFAULT_API
        self.base_url = raw_url if raw_url.endswith("/") else f"{raw_url}/"
        self.timeout = timeout
        self.cache_ttl = cache_ttl
        self.cache_size = max(0, int(cache_size))
        self._lock = threading.Lock()
        self._cache: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept-Encoding": "gzip",
            "User-Agent": "ipapi-is-python/1.0.0",
        }
        if self.key:
            headers["Authorization"] = f"Bearer {self.key}"
        return headers

    def _post_bytes(self, payload: dict[str, Any]) -> bytes:
        body = {**payload, "key": self.key, "v": 1} if self.key else payload
        req = urllib.request.Request(
            self.base_url,
            data=json.dumps(body).encode("utf-8"),
            headers=self._headers(),
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
                if resp.headers.get("Content-Encoding", "").lower() == "gzip":
                    raw = gzip.decompress(raw)
                return raw
        except urllib.error.HTTPError as exc:
            raw_bytes = exc.read()
            if exc.headers and exc.headers.get("Content-Encoding", "").lower() == "gzip":
                raw_bytes = gzip.decompress(raw_bytes)
            raw = raw_bytes.decode("utf-8", errors="replace")
            data = None
            try:
                data = json.loads(raw)
            except ValueError:
                pass
            msg = (data.get("error") if isinstance(data, dict) else None) or raw or f"HTTP {exc.code}"
            code = data.get("error_code") if isinstance(data, dict) else None
            raise IpapiError(f"ipapi.is: {msg}", status=exc.code, code=code) from exc

    def _post_json(self, payload: dict[str, Any]) -> dict[str, Any]:
        raw = self._post_bytes(payload)
        data = json.loads(raw.decode("utf-8"))
        if isinstance(data, dict) and data.get("error"):
            raise IpapiError(f"ipapi.is: {data['error']}", code=data.get("error_code"))
        return data

    def _cache_get(self, key: str) -> dict[str, Any] | None:
        if self.cache_size <= 0 or self.cache_ttl <= 0:
            return None
        now = time.monotonic()
        with self._lock:
            hit = self._cache.get(key)
            if hit is None:
                return None
            ts, val = hit
            if now - ts >= self.cache_ttl:
                self._cache.pop(key, None)
                return None
            self._cache.move_to_end(key)
            return val

    def _cache_set(self, key: str, value: dict[str, Any]) -> None:
        if self.cache_size <= 0 or self.cache_ttl <= 0:
            return
        with self._lock:
            self._cache[key] = (time.monotonic(), value)
            self._cache.move_to_end(key)
            while len(self._cache) > self.cache_size:
                self._cache.popitem(last=False)

    def lookup(self, ip: str = "", *, all_companies: bool = False, geoloc_meta: bool = False) -> dict[str, Any]:
        """Look up one IPv4/IPv6 address, AS number (e.g. 'AS15169'), or caller IP if omitted."""
        q = normalize(ip)
        cache_key = f"{q}|{int(all_companies)}|{int(geoloc_meta)}"
        if q:
            hit = self._cache_get(cache_key)
            if hit is not None:
                return hit
        payload: dict[str, Any] = {}
        if q:
            payload["q"] = q
        if all_companies:
            payload["all_companies"] = "1"
        if geoloc_meta:
            payload["geoloc_meta"] = "1"
        data = self._post_json(payload)
        if q:
            self._cache_set(cache_key, data)
        return data

    def lookup_many(self, ips: Iterable[str]) -> dict[str, dict[str, Any]]:
        """Look up many IPs or ASNs (up to 1,000 per API request; requires an API key)."""
        unique = list(dict.fromkeys(normalize(x) for x in ips if normalize(x)))
        out: dict[str, dict[str, Any]] = {}
        missing: list[str] = []
        for ip in unique:
            hit = self._cache_get(f"{ip}|0|0")
            if hit is not None:
                out[ip] = hit
            else:
                missing.append(ip)
        for i in range(0, len(missing), BULK_LIMIT):
            batch = missing[i : i + BULK_LIMIT]
            resp = self._post_json({"ips": batch})
            for ip in batch:
                if ip in resp and isinstance(resp[ip], dict):
                    out[ip] = resp[ip]
                    self._cache_set(f"{ip}|0|0", resp[ip])
        return out

    def lookup_raw(self, query_or_ips: str | Sequence[str], *, fmt: str = "toon") -> str:
        """Fetch raw formatted output (`toon`, `csv`, `text`, or `json`) — ideal for LLM prompts."""
        if isinstance(query_or_ips, str):
            q = normalize(query_or_ips)
            payload: dict[str, Any] = {"format": fmt}
            if q:
                payload["q"] = q
        else:
            payload = {"ips": [normalize(x) for x in query_or_ips], "format": fmt}
        return self._post_bytes(payload).decode("utf-8")

    def check(self, ip: str, *, block: Sequence[str] = DEFAULT_BLOCK) -> Verdict:
        """Evaluate whether an IP should be blocked, skipping private/loopback addresses."""
        addr = normalize(ip)
        if not addr or is_private(addr):
            return Verdict(ip=addr, blocked=False, private=True)
        data = self.lookup(addr)
        reasons = [flag for flag in block if flag in FLAGS and bool(data.get(FLAGS[flag]))]
        vpn_obj = data.get("vpn")
        dc_obj = data.get("datacenter")
        egress = data.get("egress_service")
        return Verdict(
            ip=addr,
            blocked=bool(reasons),
            reasons=reasons,
            vpn=vpn_obj.get("service") if isinstance(vpn_obj, Mapping) else None,
            datacenter=dc_obj.get("datacenter") if isinstance(dc_obj, Mapping) else None,
            egress_service=dict(egress) if isinstance(egress, Mapping) else None,
            warnings=_false_positive_warnings(data),
            data=data,
        )


_default_client: Client | None = None
_default_lock = threading.Lock()


def _shared() -> Client:
    global _default_client
    with _default_lock:
        if _default_client is None:
            _default_client = Client()
        return _default_client


def lookup(ip: str = "", *, all_companies: bool = False, geoloc_meta: bool = False) -> dict[str, Any]:
    return _shared().lookup(ip, all_companies=all_companies, geoloc_meta=geoloc_meta)


def lookup_many(ips: Iterable[str]) -> dict[str, dict[str, Any]]:
    return _shared().lookup_many(ips)


def lookup_raw(query_or_ips: str | Sequence[str], *, fmt: str = "toon") -> str:
    return _shared().lookup_raw(query_or_ips, fmt=fmt)


def check(ip: str, *, block: Sequence[str] = DEFAULT_BLOCK) -> Verdict:
    return _shared().check(ip, block=block)


from .middleware import asgi_guard, flask_guard  # noqa: E402

__all__ = [
    "Client",
    "IpapiError",
    "Verdict",
    "DEFAULT_API",
    "DEFAULT_BLOCK",
    "FLAGS",
    "lookup",
    "lookup_many",
    "lookup_raw",
    "check",
    "normalize",
    "is_private",
    "extract_ips",
    "asgi_guard",
    "flask_guard",
]
