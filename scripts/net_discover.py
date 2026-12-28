#!/usr/bin/env python3
"""Nmap + Net-SNMP helper (stdlib only, integrates with oui_cache.py).

Subcommands:
  nmap-scan <target> [--ports 22,80,443,161] [--ping-only] [--xml out.xml] [--json]
  nmap-parse <xml_file> [--json]
  snmp-info <host> [--community public | --v3-user U --auth-proto SHA --auth-pass P ...]
  snmp-walk <host> <oid> [--community public | --v3-user U ...]
  dns-lookup <name> [--type A] [--server 1.1.1.1] [--json]
  dns-reverse <ip> [--server 1.1.1.1] [--json]
"""
import argparse
import json
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from oui_cache import vendor_for
except ImportError:
    vendor_for = lambda _mac: None


def find_bin(name, extra_paths=()):
    p = shutil.which(name)
    if p:
        return p
    for cand in extra_paths:
        if Path(cand).exists():
            return str(cand)
    return None


def parse_nmap_xml(xml_text):
    root = ET.fromstring(xml_text)
    hosts = []
    for h in root.findall("host"):
        st = h.find("status")
        if st is not None and st.get("state") != "up":
            continue
        addrs = {}
        mac = None
        nmap_vendor = None
        for a in h.findall("address"):
            atype = a.get("addrtype")
            addrs[atype] = a.get("addr")
            if atype == "mac":
                mac = a.get("addr")
                nmap_vendor = a.get("vendor")
        hostnames = [hn.get("name") for hn in h.findall("hostnames/hostname") if hn.get("name")]
        ports = []
        for p in h.findall("ports/port"):
            pst = p.find("state")
            if pst is not None and pst.get("state") == "open":
                svc = p.find("service")
                ports.append({
                    "port": f"{p.get('portid')}/{p.get('protocol')}",
                    "service": svc.get("name") if svc is not None else None,
                    "product": svc.get("product") if svc is not None else None,
                })
        vendor = (vendor_for(mac) if mac else None) or nmap_vendor
        hosts.append({
            "ip": addrs.get("ipv4") or addrs.get("ipv6"),
            "mac": mac,
            "vendor": vendor,
            "hostnames": hostnames,
            "open_ports": ports,
        })
    return hosts


def print_hosts(hosts, as_json=False):
    if as_json:
        print(json.dumps(hosts, indent=2))
        return
    if not hosts:
        print("No live hosts found.")
        return
    for h in hosts:
        hn = f" ({', '.join(h['hostnames'])})" if h["hostnames"] else ""
        mac = h["mac"] or "-"
        vnd = h["vendor"] or "-"
        ports = ", ".join(f"{p['port']}{'/' + p['service'] if p['service'] else ''}" for p in h["open_ports"]) or "-"
        print(f"{h['ip'] or '-':<16} {mac:<18} {vnd:<28} {ports}{hn}")


def cmd_nmap_scan(a):
    nmap = find_bin("nmap", [r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"])
    if not nmap:
        print("nmap executable not found on PATH or standard Program Files paths.", file=sys.stderr)
        return 2
    cmd = [nmap, "-oX", a.xml or "-"]
    if a.ping_only:
        cmd.append("-sn")
    elif a.ports:
        cmd += ["-p", a.ports]
    cmd.append(a.target)
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        print(proc.stderr.strip() or f"nmap exited {proc.returncode}", file=sys.stderr)
        return proc.returncode
    xml_text = Path(a.xml).read_text(encoding="utf-8", errors="replace") if a.xml else proc.stdout
    print_hosts(parse_nmap_xml(xml_text), as_json=a.json)
    return 0


def cmd_nmap_parse(a):
    xml_text = Path(a.xml_file).read_text(encoding="utf-8", errors="replace")
    print_hosts(parse_nmap_xml(xml_text), as_json=a.json)
    return 0


def _snmp_auth_args(a):
    if a.v3_user:
        args = ["-v3", "-u", a.v3_user]
        if a.auth_pass and a.priv_pass:
            args += ["-l", "authPriv", "-a", a.auth_proto, "-A", a.auth_pass, "-x", a.priv_proto, "-X", a.priv_pass]
        elif a.auth_pass:
            args += ["-l", "authNoPriv", "-a", a.auth_proto, "-A", a.auth_pass]
        else:
            args += ["-l", "noAuthNoPriv"]
        return args
    return ["-v2c", "-c", a.community]


def _run_pysnmp(tool, a, oid):
    try:
        import asyncio
        from pysnmp.hlapi.v3arch.asyncio import (
            CommunityData, ContextData, ObjectIdentity, ObjectType,
            SnmpEngine, UdpTransportTarget, UsmUserData,
            get_cmd, walk_cmd,
            usmHMACMD5AuthProtocol, usmHMACSHAAuthProtocol,
            usmDESPrivProtocol, usmAesCfb128Protocol,
        )
    except ImportError:
        print(f"{tool} (Net-SNMP) not found and pysnmp is not installed.", file=sys.stderr)
        return 2

    if a.v3_user:
        auth_map = {"MD5": usmHMACMD5AuthProtocol, "SHA": usmHMACSHAAuthProtocol}
        priv_map = {"DES": usmDESPrivProtocol, "AES": usmAesCfb128Protocol}
        auth = UsmUserData(
            a.v3_user,
            authKey=a.auth_pass,
            privKey=a.priv_pass,
            authProtocol=auth_map.get(a.auth_proto.upper(), usmHMACSHAAuthProtocol) if a.auth_pass else None,
            privProtocol=priv_map.get(a.priv_proto.upper(), usmAesCfb128Protocol) if a.priv_pass else None,
        )
    else:
        auth = CommunityData(a.community, mpModel=1)

    async def _query():
        engine = SnmpEngine()
        target = await UdpTransportTarget.create((a.host, 161), timeout=2, retries=1)
        obj = ObjectType(ObjectIdentity(oid))
        if tool == "snmpget":
            err_ind, err_stat, err_idx, var_binds = await get_cmd(engine, auth, target, ContextData(), obj)
            if err_ind:
                print(err_ind, file=sys.stderr)
                return 1
            if err_stat:
                print(f"{err_stat.prettyPrint()} at {err_idx}", file=sys.stderr)
                return 1
            for vb in var_binds:
                print(vb.prettyPrint())
            return 0
        else:
            async for err_ind, err_stat, err_idx, var_binds in walk_cmd(
                engine, auth, target, ContextData(), obj, lexicographicMode=False
            ):
                if err_ind:
                    print(err_ind, file=sys.stderr)
                    return 1
                if err_stat:
                    print(f"{err_stat.prettyPrint()} at {err_idx}", file=sys.stderr)
                    return 1
                for vb in var_binds:
                    print(vb.prettyPrint())
            return 0

    return asyncio.run(_query())


def _run_snmp(tool, a, oid):
    exe = find_bin(tool, [rf"C:\usr\bin\{tool}.exe"])
    if not exe:
        return _run_pysnmp(tool, a, oid)
    cmd = [exe] + _snmp_auth_args(a) + [a.host, oid]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.stdout:
        print(proc.stdout.strip())
    if proc.returncode != 0 and proc.stderr:
        print(proc.stderr.strip(), file=sys.stderr)
    return proc.returncode


def cmd_snmp_info(a):
    rc = 0
    for name, oid in [("sysDescr", "1.3.6.1.2.1.1.1.0"), ("sysName", "1.3.6.1.2.1.1.5.0"), ("sysUpTime", "1.3.6.1.2.1.1.3.0")]:
        print(f"--- {name} ---")
        r = _run_snmp("snmpget", a, oid)
        if r != 0:
            rc = r
            if r == 2:
                return 2
    return rc


def cmd_snmp_walk(a):
    return _run_snmp("snmpwalk", a, a.oid)


def cmd_dns_lookup(a):
    try:
        import dns.resolver
        res = dns.resolver.Resolver()
        if a.server:
            res.nameservers = [a.server]
        ans = res.resolve(a.name, a.type.upper(), lifetime=4.0)
        records = [r.to_text() for r in ans]
        ttl = ans.rrset.ttl if ans.rrset else None
        if a.json:
            print(json.dumps({"name": a.name, "type": a.type.upper(), "ttl": ttl, "records": records}, indent=2))
        else:
            for r in records:
                print(f"{a.name} ({a.type.upper()}, TTL={ttl}) -> {r}")
        return 0
    except ImportError:
        import socket
        if a.type.upper() not in ("A", "AAAA"):
            print("dnspython not installed; stdlib fallback only supports A/AAAA.", file=sys.stderr)
            return 2
        fam = socket.AF_INET6 if a.type.upper() == "AAAA" else socket.AF_INET
        infos = socket.getaddrinfo(a.name, None, fam)
        records = sorted({i[4][0] for i in infos})
        if a.json:
            print(json.dumps({"name": a.name, "type": a.type.upper(), "records": records}, indent=2))
        else:
            for r in records:
                print(f"{a.name} ({a.type.upper()}) -> {r}")
        return 0
    except Exception as e:
        print(f"DNS lookup failed: {e}", file=sys.stderr)
        return 1


def cmd_dns_reverse(a):
    try:
        import dns.resolver, dns.reversename
        res = dns.resolver.Resolver()
        if a.server:
            res.nameservers = [a.server]
        rev = dns.reversename.from_address(a.ip)
        ans = res.resolve(rev, "PTR", lifetime=4.0)
        records = [r.to_text() for r in ans]
        if a.json:
            print(json.dumps({"ip": a.ip, "ptr": records}, indent=2))
        else:
            for r in records:
                print(f"{a.ip} -> {r}")
        return 0
    except ImportError:
        import socket
        host, _, _ = socket.gethostbyaddr(a.ip)
        if a.json:
            print(json.dumps({"ip": a.ip, "ptr": [host]}, indent=2))
        else:
            print(f"{a.ip} -> {host}")
        return 0
    except Exception as e:
        print(f"Reverse DNS failed: {e}", file=sys.stderr)
        return 1


def _add_snmp_flags(sp):
    sp.add_argument("host")
    sp.add_argument("--community", default="public")
    sp.add_argument("--v3-user")
    sp.add_argument("--auth-proto", default="SHA")
    sp.add_argument("--auth-pass")
    sp.add_argument("--priv-proto", default="AES")
    sp.add_argument("--priv-pass")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = p.add_subparsers(dest="cmd", required=True)

    ns = sp.add_parser("nmap-scan")
    ns.add_argument("target")
    ns.add_argument("--ports")
    ns.add_argument("--ping-only", action="store_true")
    ns.add_argument("--xml")
    ns.add_argument("--json", action="store_true")
    ns.set_defaults(f=cmd_nmap_scan)

    np = sp.add_parser("nmap-parse")
    np.add_argument("xml_file")
    np.add_argument("--json", action="store_true")
    np.set_defaults(f=cmd_nmap_parse)

    si = sp.add_parser("snmp-info")
    _add_snmp_flags(si)
    si.set_defaults(f=cmd_snmp_info)

    sw = sp.add_parser("snmp-walk")
    _add_snmp_flags(sw)
    sw.add_argument("oid")
    sw.set_defaults(f=cmd_snmp_walk)

    dl = sp.add_parser("dns-lookup")
    dl.add_argument("name")
    dl.add_argument("--type", default="A")
    dl.add_argument("--server")
    dl.add_argument("--json", action="store_true")
    dl.set_defaults(f=cmd_dns_lookup)

    dr = sp.add_parser("dns-reverse")
    dr.add_argument("ip")
    dr.add_argument("--server")
    dr.add_argument("--json", action="store_true")
    dr.set_defaults(f=cmd_dns_reverse)

    a = p.parse_args()
    sys.exit(a.f(a))


if __name__ == "__main__":
    main()
