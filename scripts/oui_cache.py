#!/usr/bin/env python3
"""Local MAC address -> manufacturer (OUI) cache (stdlib only).

Builds a SQLite cache from the public IEEE registries (MA-L 24-bit, MA-M 28-bit, MA-S 36-bit)
and answers lookups offline. Can also import nmap's nmap-mac-prefixes file for offline seeding.

  python oui_cache.py update                    # download IEEE CSVs into the cache
  python oui_cache.py lookup 00:1A:2B:33:44:55 aa-bb-cc-dd-ee-ff 0011.2233.4455
  Get-Content macs.txt | python oui_cache.py lookup -     # one MAC per line (or any text)
  python oui_cache.py import-file oui.csv       # IEEE-format CSV downloaded manually
  python oui_cache.py import-nmap [path]        # seed from nmap-mac-prefixes (no network)
  python oui_cache.py status

Cache dir: $NETDISC_CACHE, else %LOCALAPPDATA%\\network-discovery (Windows) or ~/.cache/network-discovery.
Import as a module:  from oui_cache import vendor_for
"""
import argparse
import csv
import io
import json
import os
import re
import sqlite3
import sys
import time
import urllib.request
from pathlib import Path

SOURCES = {
    "MA-L": "https://standards-oui.ieee.org/oui/oui.csv",
    "MA-M": "https://standards-oui.ieee.org/oui28/mam.csv",
    "MA-S": "https://standards-oui.ieee.org/oui36/oui36.csv",
}
BITS = {"MA-L": 24, "MA-M": 28, "MA-S": 36}
STALE_DAYS = 90
UA = "network-discovery-oui-cache/1.0 (+local use)"


def cache_dir():
    env = os.environ.get("NETDISC_CACHE")
    if env:
        base = Path(env)
    elif os.environ.get("LOCALAPPDATA"):
        base = Path(os.environ["LOCALAPPDATA"]) / "network-discovery"
    else:
        base = Path.home() / ".cache" / "network-discovery"
    base.mkdir(parents=True, exist_ok=True)
    return base


def db_path():
    return cache_dir() / "oui.sqlite"


def connect(create=False):
    p = db_path()
    if not p.exists() and not create:
        return None
    con = sqlite3.connect(p)
    con.execute("CREATE TABLE IF NOT EXISTS oui(prefix TEXT NOT NULL, bits INTEGER NOT NULL, "
                "org TEXT NOT NULL, registry TEXT NOT NULL, PRIMARY KEY(prefix, bits))")
    con.execute("CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT)")
    return con


def normalize(mac):
    h = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
    return h if len(h) >= 6 else None


def flags(hexmac):
    b = int(hexmac[:2], 16)
    out = []
    if b & 0x01:
        out.append("multicast/group")
    if b & 0x02:
        out.append("locally-administered (randomized/virtual; vendor may be meaningless)")
    return out


def lookup_hex(con, hexmac):
    if con is None:
        return None
    for bits in (36, 28, 24):
        n = bits // 4
        if len(hexmac) < n:
            continue
        row = con.execute("SELECT org, registry FROM oui WHERE prefix=? AND bits=?",
                          (hexmac[:n], bits)).fetchone()
        if row:
            return row
    return None


_CON = None


def vendor_for(mac):
    """Return manufacturer string for a MAC, or None (cache missing/unknown)."""
    global _CON
    if _CON is None:
        _CON = connect(create=False) or False
    hexmac = normalize(mac)
    if not hexmac or _CON is False:
        return None
    row = lookup_hex(_CON, hexmac)
    return row[0] if row else None


def _insert(con, rows, replace=True):
    verb = "INSERT OR REPLACE" if replace else "INSERT OR IGNORE"
    con.executemany(f"{verb} INTO oui(prefix,bits,org,registry) VALUES (?,?,?,?)", rows)


def parse_ieee_csv(text, registry):
    rows = []
    rdr = csv.reader(io.StringIO(text))
    next(rdr, None)  # header
    for r in rdr:
        if len(r) < 3:
            continue
        prefix = r[1].strip().upper()
        if not re.fullmatch(r"[0-9A-F]{6,9}", prefix):
            continue
        rows.append((prefix, len(prefix) * 4, r[2].strip(), registry))
    return rows


def cmd_update(a):
    con = connect(create=True)
    total, ok = 0, 0
    for reg, url in SOURCES.items():
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=60) as resp:
                text = resp.read().decode("utf-8-sig", errors="replace")
            rows = parse_ieee_csv(text, reg)
            if not rows:
                raise ValueError("no rows parsed")
            with con:
                con.execute("DELETE FROM oui WHERE registry=?", (reg,))
                _insert(con, rows)
            print(f"{reg}: {len(rows)} entries")
            total += len(rows)
            ok += 1
        except Exception as e:  # keep previous data for that registry on failure
            print(f"{reg}: FAILED ({e}); existing {reg} data kept", file=sys.stderr)
    if ok:
        with con:
            con.execute("INSERT OR REPLACE INTO meta VALUES('updated', ?)", (str(int(time.time())),))
    print(f"Cache: {db_path()}  (+{total} entries this run)")
    return 0 if ok == len(SOURCES) else 1


def cmd_import_file(a):
    text = Path(a.path).read_text(encoding="utf-8-sig", errors="replace")
    reg = a.registry
    rows = parse_ieee_csv(text, reg)
    con = connect(create=True)
    with con:
        _insert(con, rows)
        con.execute("INSERT OR REPLACE INTO meta VALUES('updated', ?)", (str(int(time.time())),))
    print(f"Imported {len(rows)} entries as {reg} into {db_path()}")
    return 0


def cmd_import_nmap(a):
    cands = [a.path] if a.path else [
        r"C:\Program Files (x86)\Nmap\nmap-mac-prefixes", r"C:\Program Files\Nmap\nmap-mac-prefixes",
        "/usr/share/nmap/nmap-mac-prefixes", "/usr/local/share/nmap/nmap-mac-prefixes",
        "/opt/homebrew/share/nmap/nmap-mac-prefixes"]
    path = next((c for c in cands if c and Path(c).exists()), None)
    if not path:
        print("nmap-mac-prefixes not found; pass the path explicitly", file=sys.stderr)
        return 2
    rows = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        pfx, _, org = line.partition(" ")
        if re.fullmatch(r"[0-9A-Fa-f]{6}", pfx) and org.strip():
            rows.append((pfx.upper(), 24, org.strip(), "NMAP"))
    con = connect(create=True)
    with con:
        _insert(con, rows, replace=False)  # never override IEEE data
        con.execute("INSERT OR IGNORE INTO meta VALUES('updated', ?)", (str(int(time.time())),))
    print(f"Imported {len(rows)} nmap entries (existing IEEE entries preserved) from {path}")
    return 0


def cmd_status(a):
    con = connect(create=False)
    if not con:
        print(f"No cache at {db_path()}. Run: python oui_cache.py update   (or import-nmap for offline seed)")
        return 1
    n = con.execute("SELECT COUNT(*) FROM oui").fetchone()[0]
    by = con.execute("SELECT registry, COUNT(*) FROM oui GROUP BY registry").fetchall()
    upd = con.execute("SELECT value FROM meta WHERE key='updated'").fetchone()
    print(f"Cache : {db_path()}\nEntries: {n}  " + ", ".join(f"{r}={c}" for r, c in by))
    if upd:
        age = (time.time() - int(upd[0])) / 86400
        print(f"Updated: {time.strftime('%Y-%m-%d %H:%M', time.localtime(int(upd[0])))} ({age:.0f} days ago)"
              + ("  ** STALE, run update **" if age > STALE_DAYS else ""))
    return 0


MAC_RX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])|"
                    r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![0-9A-Fa-f])|"
                    r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{12}(?![0-9A-Fa-f])")


def cmd_lookup(a):
    con = connect(create=False)
    if con is None:
        print("No OUI cache yet. Run: python oui_cache.py update  (or import-nmap)", file=sys.stderr)
    items = []
    for m in a.macs:
        if m == "-":
            items += MAC_RX.findall(sys.stdin.read())
        else:
            items.append(m)
    results = []
    for m in items:
        h = normalize(m)
        if not h:
            results.append({"mac": m, "error": "not a MAC/OUI"})
            continue
        row = lookup_hex(con, h)
        res = {"mac": m, "normalized": ":".join(h[i:i + 2] for i in range(0, min(len(h), 12), 2)),
               "vendor": row[0] if row else None, "registry": row[1] if row else None, "flags": flags(h)}
        results.append(res)
    if a.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            if "error" in r:
                print(f"{r['mac']:<20} {r['error']}")
                continue
            note = f"   [{'; '.join(r['flags'])}]" if r["flags"] else ""
            print(f"{r['normalized']:<20} {r['vendor'] or '(unknown)'}{note}")
    return 0


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = p.add_subparsers(dest="cmd", required=True)
    sp.add_parser("update").set_defaults(f=cmd_update)
    l = sp.add_parser("lookup"); l.add_argument("macs", nargs="+"); l.add_argument("--json", action="store_true"); l.set_defaults(f=cmd_lookup)
    i = sp.add_parser("import-file"); i.add_argument("path"); i.add_argument("--registry", default="MA-L", choices=list(SOURCES)); i.set_defaults(f=cmd_import_file)
    n = sp.add_parser("import-nmap"); n.add_argument("path", nargs="?"); n.set_defaults(f=cmd_import_nmap)
    sp.add_parser("status").set_defaults(f=cmd_status)
    a = p.parse_args()
    sys.exit(a.f(a))


if __name__ == "__main__":
    main()
