#!/usr/bin/env python3
"""geo.py — IP enrichment (vendor/label/geo/ASN) with graceful fallback.

- private / loopback / link-local IPs are marked "private" (DNS/Geo is meaningless)
- public IPs: try MaxMind mmdb (if python maxminddb + file given), else ip-api.com
- results are cached in geo_cache.json

usage:
    python3 geo.py 192.168.31.1 8.8.8.8
    python3 geo.py --mmdb Geolite2-City.mmdb 8.8.8.8
"""
import ipaddress
import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE_PATH = os.path.join(HERE, "geo_cache.json")


def _load_cache():
    try:
        with open(CACHE_PATH, encoding="utf-8") as f:
            return json.load(f)
    except Exception:  # noqa: BLE001
        return {}


def _save_cache(cache):
    try:
        with open(CACHE_PATH, "w", encoding="utf-8") as f:
            json.dump(cache, f, ensure_ascii=False, indent=2)
    except Exception:  # noqa: BLE001
        pass


def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return (a.is_private or a.is_loopback or a.is_link_local
                or a.is_reserved or a.is_multicast)
    except ValueError:
        return True


def _mmdb_lookup(ip, mmdb):
    if not mmdb or not os.path.exists(mmdb):
        return None
    try:
        import maxminddb
    except Exception:  # noqa: BLE001
        return None
    try:
        with maxminddb.open_database(mmdb) as db:
            rec = db.get(ip) or {}
        city = (rec.get("city") or {}).get("names", {}).get("en")
        country = (rec.get("country") or {}).get("names", {}).get("en")
        traits = rec.get("traits") or {}
        loc = rec.get("location") or {}
        return {
            "country": country,
            "city": city,
            "asn": traits.get("autonomous_system_number"),
            "org": traits.get("autonomous_system_organization"),
            "lat": loc.get("latitude"),
            "lon": loc.get("longitude"),
            "source": "mmdb",
        }
    except Exception:  # noqa: BLE001
        return None


def _api_lookup(ip, timeout=4):
    fields = "status,country,city,isp,org,as,lat,lon,query"
    url = f"http://ip-api.com/json/{ip}?fields={fields}"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            data = json.load(r)
    except Exception:  # noqa: BLE001
        return None
    if data.get("status") != "success":
        return None
    return {
        "country": data.get("country"),
        "city": data.get("city"),
        "isp": data.get("isp"),
        "asn": data.get("as"),
        "lat": data.get("lat"),
        "lon": data.get("lon"),
        "source": "ip-api",
    }


def lookup(ip, mmdb=None):
    """Return enrichment dict for a single IP (cached)."""
    if is_private(ip):
        return {"ip": ip, "private": True, "country": None, "city": None,
                "asn": None, "source": "private"}
    cache = _load_cache()
    if ip in cache:
        return cache[ip]
    res = _mmdb_lookup(ip, mmdb) or _api_lookup(ip) or {
        "ip": ip, "private": False, "country": None, "city": None,
        "asn": None, "source": "unavailable",
    }
    res.setdefault("ip", ip)
    res.setdefault("private", False)
    cache[ip] = res
    _save_cache(cache)
    return res


def main():
    args = sys.argv[1:]
    mmdb = None
    if "--mmdb" in args:
        i = args.index("--mmdb")
        mmdb = args[i + 1]
        args = args[:i] + args[i + 2:]
    for ip in args:
        print(json.dumps(lookup(ip, mmdb), ensure_ascii=False))


if __name__ == "__main__":
    main()
