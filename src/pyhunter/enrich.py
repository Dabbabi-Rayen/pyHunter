"""Threat-intelligence enrichment with VirusTotal and a local JSON cache."""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .models import Event

_HASH = re.compile(r"^[0-9a-fA-F]{32,64}$")
_DEFAULT_CACHE = "cache/virustotal.json"
_VT_BASE = "https://www.virustotal.com/api/v3"


@dataclass(frozen=True)
class EnrichmentResult:
    ioc: str
    ioc_type: str
    status: str
    source: str = "virustotal"
    cached: bool = False
    data: dict | None = None
    error: str | None = None


def extract_iocs(events: list[Event]) -> list[str]:
    """Extract unique IPs and DNS names from normalized events."""
    iocs: set[str] = set()
    for event in events:
        for value in (event.src_ip, event.dst_ip):
            if value:
                iocs.add(value)
        query = event.extra.get("query")
        if query:
            iocs.add(str(query).rstrip("."))
    return sorted(iocs)


def _ioc_type(ioc: str) -> str:
    try:
        ipaddress.ip_address(ioc)
    except ValueError:
        return "hash" if _HASH.fullmatch(ioc) else "domain"
    return "ip"


def _endpoint(ioc: str, ioc_type: str) -> str:
    if ioc_type == "url":
        identifier = base64.urlsafe_b64encode(ioc.encode()).decode().rstrip("=")
        return f"{_VT_BASE}/urls/{identifier}"
    return f"{_VT_BASE}/{ioc_type}_addresses/{ioc}" if ioc_type == "ip" else (
        f"{_VT_BASE}/files/{ioc}" if ioc_type == "hash"
        else f"{_VT_BASE}/domains/{ioc}"
    )


class VirusTotalEnricher:
    def __init__(
        self,
        api_key: str | None = None,
        cache_path: str = _DEFAULT_CACHE,
        offline: bool = False,
        timeout_s: float = 10.0,
        opener: Callable = urlopen,
    ):
        self.api_key = api_key or os.getenv("VT_API_KEY")
        self.cache_path = Path(cache_path)
        self.offline = offline
        self.timeout_s = timeout_s
        self.opener = opener
        self._cache = self._load_cache()
        if not offline and not self.api_key:
            raise ValueError("VT_API_KEY is required unless offline mode is enabled")

    def _load_cache(self) -> dict:
        if not self.cache_path.exists():
            return {}
        try:
            value = json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"cannot read VirusTotal cache {self.cache_path}: {exc}") from exc
        if not isinstance(value, dict):
            raise ValueError(f"VirusTotal cache must contain a JSON object: {self.cache_path}")
        return value

    def _save_cache(self) -> None:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.cache_path.with_suffix(self.cache_path.suffix + ".tmp")
        temporary.write_text(json.dumps(self._cache, indent=2, sort_keys=True), encoding="utf-8")
        temporary.replace(self.cache_path)

    def enrich(self, ioc: str) -> EnrichmentResult:
        ioc_type = _ioc_type(ioc)
        cached = self._cache.get(ioc)
        if cached is not None:
            cached_result = dict(cached)
            cached_result["cached"] = True
            return EnrichmentResult(**cached_result)
        if self.offline:
            return EnrichmentResult(
                ioc=ioc, ioc_type=ioc_type, status="unavailable",
                error="IOC not present in local VirusTotal cache",
            )

        request = Request(
            _endpoint(ioc, ioc_type),
            headers={"x-apikey": self.api_key, "accept": "application/json"},
        )
        try:
            with self.opener(request, timeout=self.timeout_s) as response:
                data = json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            result = EnrichmentResult(
                ioc=ioc, ioc_type=ioc_type, status="error",
                error=f"VirusTotal HTTP {exc.code}",
            )
        except (URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            result = EnrichmentResult(
                ioc=ioc, ioc_type=ioc_type, status="error", error=str(exc),
            )
        else:
            result = EnrichmentResult(
                ioc=ioc, ioc_type=ioc_type, status="ok", data=data,
            )
        self._cache[ioc] = asdict(result)
        self._save_cache()
        return result

    def enrich_many(self, iocs: list[str]) -> list[EnrichmentResult]:
        return [self.enrich(ioc) for ioc in iocs]
