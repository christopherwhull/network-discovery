# network-discovery

Local MAC-to-manufacturer (OUI) SQLite cache and Nmap + Net-SNMP discovery helper (Python stdlib only).

## Scripts

- `scripts/oui_cache.py` — Caches IEEE MA-L/MA-M/MA-S registries (or seeds from Nmap's `nmap-mac-prefixes`) in `%LOCALAPPDATA%\network-discovery\oui.sqlite` for fast offline MAC vendor lookups.
- `scripts/net_discover.py` — Runs `nmap` (or parses Nmap XML) with OUI vendor enrichment, and wraps Net-SNMP (`snmpget` / `snmpwalk`) for SNMPv2c and SNMPv3.

## Quick Usage

```powershell
# Seed OUI cache from Nmap (offline) or download IEEE registries
python scripts\oui_cache.py import-nmap
python scripts\oui_cache.py update
python scripts\oui_cache.py lookup 00:00:0C:11:22:33

# Nmap scan / XML parse with OUI enrichment
python scripts\net_discover.py nmap-scan 192.0.2.0/24 --ping-only
python scripts\net_discover.py nmap-parse scan.xml --json

# Net-SNMP v2c / v3
python scripts\net_discover.py snmp-info 192.0.2.1 --community public
python scripts\net_discover.py snmp-walk 192.0.2.1 1.3.6.1.2.1.2.2.1.2 --v3-user netmon --auth-proto SHA --auth-pass <pass> --priv-proto AES --priv-pass <priv>
```
