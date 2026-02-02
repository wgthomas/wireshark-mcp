"""Threat intelligence lookups for observed network indicators.

Optional module -- gracefully degrades if no internet or requests library.
Caches feed data to avoid repeated downloads.
"""

import time

_URLHAUS_CSV_URL = "https://urlhaus.abuse.ch/downloads/csv_recent/"
_CACHE_TTL = 3600  # 1 hour cache

_threat_cache: dict[str, set[str]] = {}
_cache_timestamp: float = 0


def _fetch_urlhaus() -> set[str]:
    """Download recent URLhaus indicators and return set of IOCs (IPs/domains)."""
    global _threat_cache, _cache_timestamp

    # Return cached if fresh
    if _threat_cache.get("urlhaus") and (time.time() - _cache_timestamp) < _CACHE_TTL:
        return _threat_cache["urlhaus"]

    try:
        import requests
        resp = requests.get(_URLHAUS_CSV_URL, timeout=15)
        resp.raise_for_status()
    except Exception:
        return _threat_cache.get("urlhaus", set())

    iocs: set[str] = set()
    for line in resp.text.split("\n"):
        if line.startswith("#") or line.startswith('"id"') or not line.strip():
            continue
        # CSV format: id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
        parts = line.split('","')
        if len(parts) >= 3:
            url = parts[2].strip('"')
            # Extract host from URL
            try:
                from urllib.parse import urlparse
                parsed = urlparse(url)
                host = parsed.hostname
                if host:
                    iocs.add(host.lower())
            except Exception:
                continue

    _threat_cache["urlhaus"] = iocs
    _cache_timestamp = time.time()
    return iocs


def check_indicators(ips: list[str], domains: list[str]) -> list[dict]:
    """Check IPs and domains against threat intelligence feeds.

    Returns list of matches with details.
    Gracefully returns empty list if feeds are unavailable.
    """
    matches = []

    try:
        urlhaus_iocs = _fetch_urlhaus()
    except Exception:
        return matches

    if not urlhaus_iocs:
        return matches

    # Check IPs
    for ip in ips:
        if ip.lower() in urlhaus_iocs:
            matches.append({
                "indicator": ip,
                "type": "ip",
                "feed": "URLhaus",
                "severity": "high",
                "description": f"IP {ip} found in URLhaus malware URL database",
            })

    # Check domains
    for domain in domains:
        if domain.lower() in urlhaus_iocs:
            matches.append({
                "indicator": domain,
                "type": "domain",
                "feed": "URLhaus",
                "severity": "high",
                "description": f"Domain {domain} found in URLhaus malware URL database",
            })

    return matches
