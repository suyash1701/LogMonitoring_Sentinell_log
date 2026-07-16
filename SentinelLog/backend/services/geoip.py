"""
geoip.py
--------
IP-to-country resolution used for the world attack map and geographic
anomaly detection.

This ships with a lightweight, dependency-free resolver that:
  1. Recognizes private/reserved IP ranges (RFC1918, loopback, link-local)
     so internal lab traffic never shows up as a bogus "foreign" country.
  2. Falls back to "Unknown" for everything else in this default build,
     since shipping accurate public IP geolocation needs either a
     licensed database (MaxMind GeoLite2 .mmdb) or a live API call.

To get real geolocation, drop in one of:
  - `pip install geoip2` + a GeoLite2-Country.mmdb file, and implement
    `_lookup_with_mmdb()` below, or
  - An HTTP geolocation API (e.g. ip-api.com, ipinfo.io) called from
    `_lookup_with_api()`, following the same server-side-only API key
    pattern used in threat_intel.py.

Both integration points are stubbed so the rest of the app (attacker
profiles, world map, geographic anomaly rule) already has a stable
`get_country(ip)` interface to call regardless of which backend is wired
up later.
"""

import ipaddress

_PRIVATE_LABEL = "Internal/Private"

# Minimal demo mapping for a handful of well-known public ranges so the
# world map has something to plot out of the box in a sandbox/demo
# environment with no external geolocation configured. Replace with a real
# MMDB or API lookup for production accuracy.
_DEMO_RANGES = [
    (ipaddress.ip_network("1.0.0.0/8"), "Australia"),
    (ipaddress.ip_network("5.0.0.0/8"), "Russia"),
    (ipaddress.ip_network("14.0.0.0/8"), "China"),
    (ipaddress.ip_network("41.0.0.0/8"), "South Africa"),
    (ipaddress.ip_network("46.0.0.0/8"), "Netherlands"),
    (ipaddress.ip_network("58.0.0.0/8"), "South Korea"),
    (ipaddress.ip_network("77.0.0.0/8"), "United Kingdom"),
    (ipaddress.ip_network("89.0.0.0/8"), "Germany"),
    (ipaddress.ip_network("103.0.0.0/8"), "India"),
    (ipaddress.ip_network("177.0.0.0/8"), "Brazil"),
    (ipaddress.ip_network("185.0.0.0/8"), "France"),
    (ipaddress.ip_network("200.0.0.0/8"), "Mexico"),
]

_COUNTRY_COORDS = {
    "Australia": (-25.27, 133.77), "Russia": (61.52, 105.32), "China": (35.86, 104.19),
    "South Africa": (-30.56, 22.94), "Netherlands": (52.13, 5.29), "South Korea": (35.9, 127.77),
    "United Kingdom": (55.38, -3.44), "Germany": (51.17, 10.45), "India": (20.59, 78.96),
    "Brazil": (-14.24, -51.93), "France": (46.23, 2.21), "Mexico": (23.63, -102.55),
    "United States": (37.09, -95.71), "Unknown": (0.0, 0.0), "Internal/Private": (0.0, 0.0),
}


def get_country(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "Unknown"

    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
        return _PRIVATE_LABEL

    for network, country in _DEMO_RANGES:
        if addr in network:
            return country

    return "Unknown"


def get_coords(country):
    return _COUNTRY_COORDS.get(country, (0.0, 0.0))


def _lookup_with_mmdb(ip):  # pragma: no cover - integration stub
    raise NotImplementedError("Attach a GeoLite2 .mmdb file and geoip2 reader here.")


def _lookup_with_api(ip):  # pragma: no cover - integration stub
    raise NotImplementedError("Attach a server-side geolocation API call here.")
