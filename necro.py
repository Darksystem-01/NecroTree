#!/usr/bin/env python3
"""NecroTree: scoped Active Directory lab enumeration orchestrator.

The program coordinates existing, locally installed tools. It does not implement
credential attacks itself. Passwords are never written to run reports; helper
files are mode 0600 and removed as soon as their subprocess exits.
"""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable


ROOT = Path(__file__).resolve().parent
RUNS = ROOT / "runs"
BH_CLI = Path.home() / "Downloads/AD-Tools/BloodHoundCE/bloodhound-cli"
BH_PY = shutil.which("bloodhound-python") or str(Path.home() / ".local/bin/bloodhound-python")
GETNP = shutil.which("GetNPUsers.py") or shutil.which("impacket-GetNPUsers") or str(Path.home() / "tools/impacket-GetNPUsers")
GETSPN = shutil.which("GetUserSPNs.py") or shutil.which("impacket-GetUserSPNs") or str(Path.home() / "tools/impacket-GetUserSPNs")

# 34 TCP ports that commonly expose AD/DC and adjacent Windows infrastructure.
TCP_PORTS = [
    21, 22, 25, 53, 80, 88, 110, 111, 135, 139, 143, 389, 443, 445, 464,
    587, 593, 636, 993, 995, 1433, 1521, 2049, 3268, 3269, 3306, 3389,
    5432, 5985, 5986, 8080, 8443, 9389, 47001,
]
UDP_PORTS = [53, 67, 68, 88, 123, 137, 138, 389, 464, 500, 5353, 5355]


def safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._-")[:100] or "target"


def validate_target(value: str) -> str:
    value = value.strip()
    if not value or any(ch in value for ch in "/\\\n\r\t "):
        raise ValueError("Target bitta IP yoki hostname bo‘lishi kerak (CIDR/range qabul qilinmaydi).")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        if not re.fullmatch(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", value):
            raise ValueError("Target IP yoki DNS hostname formatida emas.")
    return value


def make_run(target: str, label: str) -> Path:
    RUNS.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    path = RUNS / f"{stamp}_{safe_name(label)}_{safe_name(target)}"
    path.mkdir(mode=0o700)
    return path


def tool_exists(name: str) -> bool:
    return bool(shutil.which(name))


def write_text(path: Path, data: str) -> None:
    path.write_text(data, encoding="utf-8", errors="replace")
    try:
        path.chmod(0o600)
    except OSError:
        pass


def secure_tree(root: Path) -> None:
    """Apply private permissions to every collected file, including tool outputs."""
    for path in root.rglob("*"):
        try:
            path.chmod(0o700 if path.is_dir() else 0o600)
        except OSError:
            pass
    try:
        root.chmod(0o700)
    except OSError:
        pass


def run_capture(label: str, argv: list[str], outdir: Path, timeout: int = 180,
                stdin: str | None = None, env: dict[str, str] | None = None,
                cwd: Path | None = None) -> tuple[int, str]:
    """Run a non-interactive tool, preserve full output, and avoid shell parsing."""
    safe = [str(x) for x in argv]
    print(f"\n[+] {label}")
    print("    " + " ".join(safe))
    try:
        cp = subprocess.run(safe, input=stdin, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=timeout, env=env,
                            check=False, cwd=cwd)
        result = cp.stdout or ""
        write_text(outdir / f"{safe_name(label)}.txt", result)
        lines = result.splitlines()
        for line in lines[:35]:
            print("    " + line)
        if len(lines) > 35:
            print(f"    … ({len(lines)-35} qator qolgan faylda)")
        if cp.returncode:
            print(f"    [!] exit={cp.returncode}; to‘liq natija faylda")
        return cp.returncode, result
    except FileNotFoundError:
        msg = f"[SKIP] tool topilmadi: {safe[0]}\n"
        write_text(outdir / f"{safe_name(label)}.txt", msg)
        print("    " + msg.strip())
        return 127, msg
    except subprocess.TimeoutExpired as exc:
        result = (exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes)
                  else exc.stdout or "") + f"\n[TIMEOUT after {timeout}s]\n"
        write_text(outdir / f"{safe_name(label)}.txt", result)
        print(f"    [!] {timeout}s timeout; qisman natija saqlandi")
        return 124, result


def run_interactive(label: str, argv: list[str], outdir: Path) -> int:
    """Run an interactive tool with the user's terminal attached."""
    print(f"\n[+] {label}\n    " + " ".join(argv))
    print("    Interaktiv chiqish terminalda ko‘rinadi; maxfiy ma’lumot jurnalga yozilmaydi.")
    try:
        return subprocess.run(argv, check=False).returncode
    except FileNotFoundError:
        print(f"[!] Tool topilmadi: {argv[0]}")
        return 127


def run_secret_cli(label: str, script: str, args: list[str], password: str,
                   outdir: Path, timeout: int = 180) -> tuple[int, str]:
    """Run an Impacket script with the secret inserted after process creation."""
    code = ("import runpy,sys; a=sys.argv[1:]; script=a.pop(0); "
            "secret=sys.stdin.readline().rstrip('\\n'); "
            "a=[x.replace('__NECROTREE_SECRET__',secret) for x in a]; "
            "sys.argv=[script,*a]; runpy.run_path(script,run_name='__main__')")
    argv = [sys.executable, "-c", code, script, *args]
    print(f"\n[+] {label} (password stdin orqali, argv/logga yozilmaydi)")
    try:
        cp = subprocess.run(argv, input=password + "\n", text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=timeout, check=False)
        result = cp.stdout or ""
        write_text(outdir / f"{safe_name(label)}.txt", result)
        for line in result.splitlines()[:35]:
            print("    " + line)
        if len(result.splitlines()) > 35:
            print("    … to‘liq natija faylda")
        if cp.returncode:
            print(f"    [!] exit={cp.returncode}")
        return cp.returncode, result
    except subprocess.TimeoutExpired as exc:
        result = (exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes)
                  else exc.stdout or "") + f"\n[TIMEOUT after {timeout}s]\n"
        write_text(outdir / f"{safe_name(label)}.txt", result)
        return 124, result
    except FileNotFoundError:
        result = f"[SKIP] script topilmadi: {script}\n"
        write_text(outdir / f"{safe_name(label)}.txt", result)
        return 127, result


def run_module_secret_cli(label: str, module: str, args: list[str], password: str,
                          outdir: Path, timeout: int = 300) -> tuple[int, str]:
    """Run a Python-installed NetExec/CME module with its password kept off argv."""
    code = ("import runpy,sys; module=sys.argv[1]; a=sys.argv[2:]; "
            "secret=sys.stdin.readline().rstrip('\\n'); "
            "a=[x.replace('__NECROTREE_SECRET__',secret) for x in a]; "
            "sys.argv=[module,*a]; runpy.run_module(module,run_name='__main__')")
    argv = [sys.executable, "-c", code, module, *args]
    print(f"\n[+] {label} (credential process argv’ga yozilmaydi)")
    try:
        cp = subprocess.run(argv, input=password + "\n", text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=timeout, check=False)
        result = (cp.stdout or "").replace(password, "[REDACTED]")
        write_text(outdir / f"{safe_name(label)}.txt", result)
        for line in result.splitlines()[:35]:
            print("    " + line)
        if cp.returncode:
            print(f"    [!] exit={cp.returncode}; tool mavjud bo‘lmasligi yoki xato bo‘lishi mumkin")
        return cp.returncode, result
    except subprocess.TimeoutExpired as exc:
        result = (exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes)
                  else exc.stdout or "") + f"\n[TIMEOUT after {timeout}s]\n"
        write_text(outdir / f"{safe_name(label)}.txt", result.replace(password, "[REDACTED]"))
        return 124, result
    except Exception as exc:
        result = f"[ERROR] {type(exc).__name__}: {exc}\n"
        write_text(outdir / f"{safe_name(label)}.txt", result)
        return 1, result


def confirm_scope(target: str) -> None:
    print(f"Nishon: {target}")
    print("Faqat o‘zingizga tegishli yoki yozma ruxsat berilgan HTB/CTF/lab tizimida davom eting.")
    if input("Ruxsat borligini tasdiqlaysizmi? [y/N] ").strip().lower() not in {"y", "yes", "ha"}:
        raise SystemExit("To‘xtatildi: ruxsat tasdiqlanmadi.")


def tcp_scan(target: str, outdir: Path, udp: bool = False,
             all_ports: bool = False) -> list[int]:
    ports = "-" if all_ports else ",".join(map(str, TCP_PORTS))
    rc, output = run_capture("nmap-tcp", ["nmap", "-Pn", "-sT", "-sV", "-sC", "--open",
        "-T4", "--reason", "-p", ports, "-oN", str(outdir / "nmap-tcp.nmap"), target],
        outdir, timeout=1200)
    if rc == 127:
        return []
    found: list[int] = []
    for m in re.finditer(r"(?m)^(\d+)/tcp\s+open\b", output):
        found.append(int(m.group(1)))
    if udp:
        run_capture("nmap-udp", ["nmap", "-Pn", "-sU", "--open", "-T3", "--reason",
            "-p", ",".join(map(str, UDP_PORTS)), "-oN", str(outdir / "nmap-udp.nmap"), target],
            outdir, timeout=1800)
    return found


def smb_disk_shares(text: str) -> list[str]:
    """Extract disk shares from Samba's `smbclient -L` output."""
    shares: list[str] = []
    for line in text.splitlines():
        match = re.match(r"^\s*([^\s]+)\s+Disk(?:\s|$)", line, re.IGNORECASE)
        if match:
            name = match.group(1)
            if name not in shares:
                shares.append(name)
    return shares


def readable_smb_shares(permission_text: str, listed: list[str]) -> list[str]:
    """Use SMBMap's share-level READ result when it produced a recognizable table."""
    permissions: dict[str, str] = {}
    for share in listed:
        pattern = re.compile(rf"(?im)^\s*{re.escape(share)}\s+(READ(?:\s+ONLY)?|READ\s*,\s*WRITE|NO ACCESS)\b")
        match = pattern.search(permission_text)
        if match:
            permissions[share.casefold()] = match.group(1).upper()
    if not permissions:
        return listed
    return [s for s in listed if permissions.get(s.casefold(), "READ") != "NO ACCESS"]


def download_smb_shares(target: str, username: str, domain: str, auth: Path,
                        listed: list[str], outdir: Path, download_all: bool) -> list[Path]:
    """Collect readable non-admin shares into this run's private evidence folder."""
    if not listed:
        print("[+] SMB disk share topilmadi; yig‘ish o‘tkazilmadi.")
        return []
    restricted = {"ADMIN$", "C$", "D$", "E$", "IPC$", "PRINT$"}
    ordinary = [s for s in listed if s.upper() not in restricted]
    special = [s for s in listed if s.upper() in restricted]
    print(f"[+] SMB disk share’lar: {', '.join(listed)}")
    if special:
        write_text(outdir / "smb-special-shares-skipped.txt",
                   "Admin/system share’lar default bo‘yicha yig‘ilmadi: " + ", ".join(special) + "\n")
    if not ordinary:
        print("[+] Maxsus bo‘lmagan SMB share yo‘q.")
        return []
    if not download_all:
        answer = input("Maxsus bo‘lmagan share’lardan o‘qiladiganlarini to‘liq yuklab olaymi? [y/N] ").strip().lower()
        if answer not in {"y", "yes", "ha"}:
            print("[+] SMB yig‘ish foydalanuvchi tanlovi bilan o‘tkazib yuborildi.")
            return []
    root = outdir / "shares"
    root.mkdir(mode=0o700, exist_ok=True)
    downloaded: list[Path] = []
    for share in ordinary:
        dest = root / safe_name(share)
        dest.mkdir(mode=0o700, exist_ok=True)
        # smbclient's recursive mget preserves the share's directory tree. `all` also
        # includes dot-prefixed names; errors for unreadable paths stay in the log.
        rc, result = run_capture(f"smb-download-{safe_name(share)}", ["smbclient", "-A", str(auth),
            f"//{target}/{share}", "-c", "recurse ON; prompt OFF; mget *; mget .*"],
            outdir, 1800, cwd=dest)
        if rc == 0:
            downloaded.append(dest)
        else:
            print(f"    [!] {share}: ayrim fayllar o‘qilmadi; logni tekshiring.")
    return downloaded


def scan_share_artifacts(share_dirs: list[Path], outdir: Path) -> int:
    """Index likely credential/config artifacts locally without printing secret values."""
    interesting_names = re.compile(
        r"(?i)(unattend|sysprep|groups\.xml|services\.xml|scheduledtasks\.xml|"
        r"web\.config|appsettings|\.kdbx$|\.rdp$|\.pem$|\.key$|\.pfx$|\.ppk$|"
        r"\.config$|\.ini$|\.ps1$|\.bat$|\.cmd$|\.xml$|\.sql$|\.bak$)"
    )
    markers = re.compile(r"(?i)(cpassword|password|passwd|credential|client_secret|api[_-]?key|BEGIN .*PRIVATE KEY|(?:HTB|JET|flag)\{)")
    hits: list[str] = ["# Share artifact index", "", "Secret values are intentionally omitted.", ""]
    for share_dir in share_dirs:
        for path in share_dir.rglob("*"):
            if not path.is_file():
                continue
            try:
                rel = str(path.relative_to(outdir))
            except ValueError:
                continue
            if interesting_names.search(path.name):
                hits.append(f"- Interesting filename: `{rel}`")
            if path.stat().st_size > 4 * 1024 * 1024:
                continue
            try:
                data = path.read_bytes()
                if b"\0" in data[:4096]:
                    continue
                text = data.decode("utf-8", errors="ignore")
            except OSError:
                continue
            matched = sorted({m.group(0).lower() for m in markers.finditer(text)})
            if matched:
                hits.append(f"- Marker(s) {', '.join('`'+m+'`' for m in matched)}: `{rel}`")
    write_text(outdir / "share-artifact-index.md", "\n".join(hits) + "\n")
    return len(hits) - 4


def service_enum(target: str, domain: str | None, ports: list[int], outdir: Path) -> None:
    """Add lightweight, anonymous protocol metadata probes for detected services."""
    if domain and 53 in ports and shutil.which("dig"):
        for name, kind in ((domain, "SOA"), (f"_ldap._tcp.dc._msdcs.{domain}", "SRV"),
                           (f"_kerberos._tcp.{domain}", "SRV")):
            run_capture(f"dns-{kind.lower()}-{safe_name(name)}",
                        ["dig", f"@{target}", "+time=2", "+tries=1", "+noall", "+answer", name, kind],
                        outdir, 12)
    if 53 in ports and shutil.which("dig"):
        run_capture("dns-reverse", ["dig", f"@{target}", "+time=2", "+tries=1", "+noall", "+answer",
                    "-x", target], outdir, 12)

    web_ports = {80: "http", 443: "https", 8080: "http", 8443: "https",
                 5985: "http", 5986: "https", 47001: "http"}
    if shutil.which("curl"):
        for port in sorted(set(ports) & web_ports.keys()):
            scheme = web_ports[port]
            path = "/wsman" if port in {5985, 5986, 47001} else "/"
            run_capture(f"http-{port}", ["curl", "-ksS", "-D", "-", "-o", "/dev/null",
                        "--max-time", "8", f"{scheme}://{target}:{port}{path}"], outdir, 12)
    if shutil.which("openssl"):
        for port in sorted(set(ports) & {443, 636, 993, 995, 3269, 5986, 8443}):
            run_capture(f"tls-{port}", ["timeout", "10", "openssl", "s_client", "-connect",
                        f"{target}:{port}", "-servername", target, "-brief"], outdir, 14,
                        stdin="")


LDAP_QUERIES = {
    "users": ("(&(objectCategory=person)(objectClass=user))",
              ["sAMAccountName", "userPrincipalName", "displayName", "description", "info",
               "servicePrincipalName", "userAccountControl", "pwdLastSet", "lastLogonTimestamp",
               "adminCount", "memberOf", "whenCreated", "objectSid"]),
    "groups": ("(objectCategory=group)",
               ["cn", "sAMAccountName", "description", "member", "memberOf", "adminCount", "objectSid"]),
    "computers": ("(objectCategory=computer)",
                  ["cn", "dNSHostName", "operatingSystem", "operatingSystemVersion",
                   "servicePrincipalName", "userAccountControl", "lastLogonTimestamp", "memberOf"]),
    "gpos": ("(objectClass=groupPolicyContainer)",
             ["displayName", "name", "gPCFileSysPath", "gPCFunctionalityVersion", "flags", "whenChanged"]),
    "trusts": ("(objectClass=trustedDomain)",
               ["trustPartner", "trustDirection", "trustType", "trustAttributes", "flatName"]),
    "ous": ("(objectCategory=organizationalUnit)", ["ou", "name", "description", "gPLink"]),
    "gmsa-accounts": ("(objectClass=msDS-GroupManagedServiceAccount)",
                      ["cn", "sAMAccountName", "servicePrincipalName", "msDS-GroupMSAMembership"]),
    "delegation": ("(|(msDS-AllowedToDelegateTo=*)(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=16777216))",
                    ["sAMAccountName", "dNSHostName", "userAccountControl", "msDS-AllowedToDelegateTo"]),
    "admincount-objects": ("(adminCount=1)", ["sAMAccountName", "cn", "objectCategory", "memberOf"]),
    # Detection-only filters: return computer names, never LAPS password attributes.
    "laps-password-configured": ("(|(ms-Mcs-AdmPwd=*)(msLAPS-Password=*)(msLAPS-EncryptedPassword=*))",
                                  ["cn", "dNSHostName", "operatingSystem"]),
}


def ldap_inventory(target: str, domain: str, outdir: Path, label: str,
                   auth_args: list[str], ldap_scheme: str = "ldap") -> set[str]:
    """Collect common directory objects and policy metadata through LDAP."""
    base = "DC=" + ",DC=".join(domain.split("."))
    users: set[str] = set()
    for name, (ldap_filter, attrs) in LDAP_QUERIES.items():
        _, data = run_capture(f"ldap-{label}-{name}",
            ["ldapsearch", "-LLL", *auth_args, "-H", f"{ldap_scheme}://{target}", "-b", base,
             ldap_filter, *attrs], outdir, 180)
        if name == "users":
            users.update(re.findall(r"(?im)^sAMAccountName:\s*([^\s]+)", data))
    # The domain object contains useful policy and identity fields.
    run_capture(f"ldap-{label}-domain-policy", ["ldapsearch", "-LLL", *auth_args,
        "-H", f"{ldap_scheme}://{target}", "-b", base, "-s", "base",
        "(objectClass=domain)", "distinguishedName", "objectSid", "minPwdLength",
        "maxPwdAge", "minPwdAge", "lockoutThreshold", "lockoutDuration",
        "lockOutObservationWindow", "pwdProperties", "ms-DS-MachineAccountQuota"], outdir, 120)
    # Query the AD configuration partition for published PKI/CA objects as a companion to Certipy.
    _, rootdse = run_capture(f"ldap-{label}-configuration-rootdse", ["ldapsearch", "-LLL", *auth_args,
        "-H", f"{ldap_scheme}://{target}", "-s", "base", "-b", "", "configurationNamingContext"], outdir, 45)
    config_match = re.search(r"(?im)^configurationNamingContext:\s*(.+)$", rootdse)
    if config_match:
        config_dn = config_match.group(1).strip()
        for name, ldap_filter, attrs in (
            ("pki-cas", "(objectClass=pKIEnrollmentService)", ["cn", "dNSHostName", "certificateTemplates", "flags"]),
            ("pki-templates", "(objectClass=pKICertificateTemplate)", ["cn", "displayName", "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag", "pKIExtendedKeyUsage"]),
        ):
            run_capture(f"ldap-{label}-{name}", ["ldapsearch", "-LLL", *auth_args,
                "-H", f"{ldap_scheme}://{target}", "-b", f"CN=Public Key Services,CN=Services,{config_dn}",
                ldap_filter, *attrs], outdir, 120)
    return users


def anonymous_enum(target: str, outdir: Path, domain: str | None,
                   ldap_scheme: str = "ldap") -> list[str]:
    users: set[str] = set()
    ldap_url = f"{ldap_scheme}://{target}"
    _, rootdse = run_capture("ldap-anonymous-rootdse", ["ldapsearch", "-LLL", "-x", "-H", ldap_url,
        "-s", "base", "-b", "", "defaultNamingContext", "namingContexts", "dnsHostName"], outdir, 50)
    base_match = re.search(r"(?im)^defaultNamingContext:\s*(.+)$", rootdse)
    base = base_match.group(1).strip() if base_match else ("DC=" + ",DC=".join(domain.split(".")) if domain else "")
    if base:
        users.update(ldap_inventory(target, domain or base, outdir, "anonymous", ["-x"], ldap_scheme))
    run_capture("smb-anonymous-shares", ["smbclient", "-N", "-L", f"//{target}"], outdir, 60)
    run_capture("smbmap-anonymous", ["smbmap", "-H", target, "-u", "", "-p", "",
                "--no-color", "--no-update", "-q"], outdir, 90)
    rpcdump = shutil.which("rpcdump.py") or shutil.which("impacket-rpcdump")
    if rpcdump:
        run_capture("rpc-anonymous-endpoints", [rpcdump, target], outdir, 120)
    _, rpc = run_capture("rpc-anonymous", ["rpcclient", "-U", "", "-N", target, "-c",
        "querydominfo;getdompwinfo;enumdomusers;enumdomgroups"], outdir, 90)
    users.update(re.findall(r"(?im)\buser:\[([^\]]+)\]", rpc))
    users.update(re.findall(r"(?im)\buser:\s*([^\s\[]+)", rpc))
    run_capture("enum4linux-ng-anonymous", ["enum4linux-ng", "-A", "-oA",
        str(outdir / "enum4linux-anonymous"), target], outdir, 240)
    userfile = outdir / "users.txt"
    write_text(userfile, "\n".join(sorted(users, key=str.casefold)) + ("\n" if users else ""))
    print(f"[+] Anonim usulda topilgan username: {len(users)}")
    return sorted(users, key=str.casefold)


def credential_enum(target: str, domain: str, username: str, password: str,
                    outdir: Path, users: set[str], ldap_scheme: str = "ldap",
                    download_all_shares: bool = False) -> list[Path]:
    bind_user = username if "@" in username or "\\" in username else f"{username}@{domain}"
    share_dirs: list[Path] = []
    with tempfile.TemporaryDirectory(prefix="necrotree-auth-") as temp:
        auth = Path(temp) / "samba.auth"
        auth.write_text(f"username = {username}\npassword = {password}\ndomain = {domain}\n", encoding="utf-8")
        auth.chmod(0o600)
        pwfile = Path(temp) / "ldap.password"
        pwfile.write_text(password, encoding="utf-8")
        pwfile.chmod(0o600)
        users.update(ldap_inventory(target, domain, outdir, "auth",
                                    ["-x", "-D", bind_user, "-y", str(pwfile)], ldap_scheme))
        _, shares_text = run_capture("smb-auth-shares", ["smbclient", "-A", str(auth), "-L", f"//{target}"], outdir, 90)
        run_capture("rpc-auth-domain-enum", ["rpcclient", "-A", str(auth), target, "-c",
            "querydominfo;getdompwinfo;enumdomusers;enumdomgroups"], outdir, 120)

    rpcdump = shutil.which("rpcdump.py") or shutil.which("impacket-rpcdump")
    if rpcdump:
        run_secret_cli("rpc-auth-endpoints", rpcdump,
            [f"{domain}/{username}:__NECROTREE_SECRET__@{target}"], password, outdir)
    getadusers = shutil.which("GetADUsers.py") or shutil.which("impacket-GetADUsers")
    if getadusers:
        run_secret_cli("impacket-auth-users", getadusers,
            ["-all", "-dc-ip", target,
             f"{domain}/{username}:__NECROTREE_SECRET__@{target}"], password, outdir)

        _, smbmap_text = run_capture("smbmap-auth-recursive", ["smbmap", "-H", target, "-u", username, "-d", domain,
            "--prompt", "--no-color", "--no-update", "-r"], outdir, 300)
        print("    SMBMap share/yo‘l ruxsatlari ko‘rsatildi; parol terminalda alohida so‘raldi.")
        write_text(outdir / "smb-share-permissions.txt", smbmap_text)
        if shutil.which("nxc"):
            run_module_secret_cli("netexec-smb-shares", "nxc",
                ["smb", target, "-u", username, "-d", domain, "-p", "__NECROTREE_SECRET__", "--shares"],
                password, outdir)
        else:
            write_text(outdir / "netexec-status.txt",
                "NetExec (nxc) topilmadi; authenticated share/yo‘l ruxsatlari smbmap -r bilan tekshirildi.\n")
        shares = readable_smb_shares(smbmap_text, smb_disk_shares(shares_text))
        share_dirs = download_smb_shares(target, username, domain, auth,
            shares, outdir, download_all_shares)
    if share_dirs:
        count = scan_share_artifacts(share_dirs, outdir)
        print(f"[+] Share ichida qiziqarli artifact/credential marker: {count}; qiymatlar ko‘rsatilmagan.")
    userfile = outdir / "users.txt"
    write_text(userfile, "\n".join(sorted(users, key=str.casefold)) + ("\n" if users else ""))
    return share_dirs


def asrep_audit(target: str, domain: str, users: Iterable[str], outdir: Path) -> Path | None:
    userfile = outdir / "users.txt"
    user_list = list(users)
    if not user_list:
        print("[!] AS-REP: username list topilmadi; tekshiruv o‘tkazilmadi.")
        return None
    output = outdir / "asrep-hashes.txt"
    argv = [GETNP, f"{domain}/", "-dc-ip", target, "-usersfile", str(userfile),
            "-request", "-format", "hashcat", "-outputfile", str(output)]
    rc, text = run_capture("kerberos-asrep-audit", argv, outdir, 240)
    if output.exists():
        output.chmod(0o600)
        print(f"[+] AS-REP natija: {output} ({output.stat().st_size} bayt)")
        return output
    if "does not require preauth" in text.lower() or "hash" in text.lower():
        write_text(output, text)
        return output
    if rc not in (0, 1):
        print("[!] AS-REP utilitasi ishlamadi; yuqoridagi logni tekshiring.")
    else:
        print("[+] AS-REP: yuborilgan username’larda pre-auth zaifligi aniqlanmadi.")
    return None


def kerberos_user_enum(target: str, domain: str, users: set[str], outdir: Path) -> set[str]:
    """Validate discovered account names using Kerberos AS-REQ responses."""
    userfile = outdir / "users.txt"
    if not users or not shutil.which("kerbrute"):
        return users
    write_text(userfile, "\n".join(sorted(users, key=str.casefold)) + "\n")
    _, output = run_capture("kerberos-user-enum", ["kerbrute", "userenum", "--safe", "--dc", target,
        "-d", domain, "-t", "4", "-o", str(outdir / "kerbrute-valid-users.txt"), str(userfile)], outdir, 300)
    valid = set(re.findall(r"(?im)VALID USERNAME:\s*([^\s@]+)(?:@[^\s]+)?", output))
    if valid:
        users.update(valid)
        print(f"[+] Kerberos valid username: {len(valid)}")
    return users


def adcs_audit(target: str, domain: str, username: str, password: str,
               ports: list[int], dc_host: str | None, outdir: Path) -> None:
    """Run Certipy find with a stdin-fed password so it never appears in argv/logs."""
    if not shutil.which("certipy") or not ({389, 636} & set(ports)):
        return
    cert_user = username
    if "\\" in cert_user:
        cert_user = cert_user.rsplit("\\", 1)[-1]
    if "@" not in cert_user:
        cert_user = f"{cert_user}@{domain}"
    code = ("import sys; from certipy.entry import main; a=sys.argv[1:]; "
            "secret=sys.stdin.readline().rstrip('\\n'); "
            "a[a.index('__NECROTREE_SECRET__')]=secret; "
            "sys.argv=['certipy','find',*a]; main()")
    argv = ["/usr/bin/python3", "-c", code, "-u", cert_user, "-p", "__NECROTREE_SECRET__",
            "-dc-ip", target, "-stdout", "-text"]
    if 636 not in ports:
        argv.extend(["-ldap-scheme", "ldap"])
    if dc_host:
        argv.extend(["-dc-host", dc_host])
    print("\n[+] AD CS/Certipy find (parol stdin orqali, process argumentiga emas)")
    try:
        cp = subprocess.run(argv, input=password + "\n", text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=600, check=False)
        output = cp.stdout or ""
        write_text(outdir / "adcs-certipy-find.txt", output)
        for line in output.splitlines()[:45]:
            print("    " + line)
        if cp.returncode:
            print(f"    [!] Certipy exit={cp.returncode}; to‘liq natija adcs-certipy-find.txt’da")
    except subprocess.TimeoutExpired:
        print("[!] Certipy 10 daqiqada tugamadi; qisman natijani tekshiring.")
    except Exception as exc:
        print(f"[!] Certipy xatosi: {exc}")


def kerberoast_audit(target: str, domain: str, username: str, password: str, outdir: Path) -> None:
    prefix = outdir / "kerberoast"
    target_arg = f"{domain}/{username}:__NECROTREE_SECRET__@{target}"
    if Path(GETSPN).exists() or shutil.which(GETSPN):
        run_secret_cli("Kerberoast SPN audit", GETSPN,
            [target_arg, "-dc-ip", target, "-request", "-outputfile", str(prefix) + ".hashes"], password, outdir, 600)
    if Path(str(prefix) + ".hashes").exists():
        Path(str(prefix) + ".hashes").chmod(0o600)


def bloodhound_collect(target: str, domain: str, username: str, password: str,
                       dc_host: str | None, outdir: Path) -> Path | None:
    if not Path(BH_PY).exists() and not shutil.which("bloodhound-python"):
        print("[!] bloodhound-python yo‘q; Windows’dagi SharpHound CE usulini README’dan ko‘ring.")
        return None
    prefix = safe_name(f"{domain}_{username}_{datetime.now().strftime('%Y%m%d-%H%M%S')}")
    # Keep the password out of the operating-system argv and the captured logs.
    code = ("import sys; from bloodhound import main; a=sys.argv[1:]; "
            "secret=sys.stdin.readline().rstrip('\\n'); "
            "a[a.index('__NECROTREE_SECRET__')]=secret; "
            "sys.argv=['bloodhound-python', *a]; main()")
    child_args = ["/usr/bin/python3", "-c", code, "-u", username, "-p", "__NECROTREE_SECRET__", "-d", domain,
                  "-ns", target, "-c", "All", "--zip", "-op", prefix]
    if dc_host:
        child_args.extend(["-dc", dc_host])
    print("\n[+] BloodHound.py collector (parol stdin orqali, process argumentiga emas)")
    try:
        cp = subprocess.run(child_args, cwd=outdir, input=password + "\n", text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=1800, check=False)
        out = cp.stdout or ""
        write_text(outdir / "bloodhound-collection.txt", out)
        for line in out.splitlines()[:35]:
            print("    " + line)
        archives = sorted(outdir.glob("*.zip"), key=lambda p: p.stat().st_mtime, reverse=True)
        if archives:
            archives[0].chmod(0o600)
            print(f"[+] BloodHound ZIP: {archives[0]}")
            return archives[0]
        print(f"[!] BloodHound collector exit={cp.returncode}; ZIP topilmadi.")
    except subprocess.TimeoutExpired:
        print("[!] BloodHound collector 30 daqiqada tugamadi.")
    except Exception as exc:
        print(f"[!] BloodHound collector xatosi: {exc}")
    return None


def bloodhound_upload(file_path: Path, base_url: str, username: str, password: str,
                      verify_tls: bool = True) -> bool:
    """Upload ZIP/JSON to a BloodHound CE instance using the documented API flow."""
    import ssl
    base_url = base_url.rstrip("/")
    parsed = urlsplit(base_url)
    local_hosts = {"localhost", "127.0.0.1", "::1"}
    if parsed.hostname not in local_hosts and parsed.scheme != "https":
        print("[!] Remote BloodHound CE uchun HTTPS kerak; login ma’lumoti plain HTTP orqali yuborilmadi.")
        return False
    payload = json.dumps({"login_method": "secret", "username": username,
                          "secret": password}).encode()
    context = None if verify_tls else ssl._create_unverified_context()

    def request(url: str, data: bytes | None = None, headers: dict[str, str] | None = None):
        req = urllib.request.Request(url, data=data, headers=headers or {}, method="POST")
        return urllib.request.urlopen(req, timeout=40, context=context)

    try:
        with request(base_url + "/api/v2/login", payload,
            {"Content-Type": "application/json", "Accept": "application/json"}) as resp:
            login = json.loads(resp.read().decode())
        token = login.get("data", {}).get("session_token")
        if not token:
            print("[!] BloodHound API login token qaytarmadi.")
            return False
        auth = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        with request(base_url + "/api/v2/file-upload/start", b"", auth) as resp:
            started = json.loads(resp.read().decode())
        job_id = started.get("data", {}).get("id")
        if job_id is None:
            print("[!] Upload job ID olinmadi.")
            return False
        content_type = "application/zip" if file_path.suffix.lower() == ".zip" else "application/json"
        headers = {**auth, "Content-Type": content_type, "X-File-Upload-Name": file_path.name}
        with request(base_url + f"/api/v2/file-upload/{job_id}", file_path.read_bytes(), headers):
            pass
        with request(base_url + f"/api/v2/file-upload/{job_id}/end", b"", auth):
            pass
        print(f"[+] BloodHound CE ingest yuborildi: {file_path.name}; job={job_id}")
        print(f"[+] Explorer: {base_url}/ui/explore")
        return True
    except urllib.error.HTTPError as exc:
        print(f"[!] BloodHound upload HTTP {exc.code}: {exc.read(1000).decode(errors='replace')}")
    except Exception as exc:
        print(f"[!] BloodHound upload xatosi: {exc}")
    return False


def ensure_local_bloodhound(base_url: str) -> bool:
    """Start the local CE stack and wait for its listener before API ingest."""
    parsed = urlsplit(base_url)
    if parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        return True
    if not BH_CLI.exists():
        print(f"[!] Local BloodHound CLI topilmadi: {BH_CLI}")
        return False
    print("[+] Local BloodHound CE konteynerlarini ishga tushiryapman...")
    try:
        cp = subprocess.run([str(BH_CLI), "up"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=300, check=False)
        if cp.returncode:
            print(f"[!] bloodhound-cli up exit={cp.returncode}; log maxfiy qiymatlar bo‘lishi mumkinligi uchun ko‘rsatilmaydi.")
            return False
    except Exception as exc:
        print(f"[!] Local BloodHound ishga tushmadi: {exc}")
        return False
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((parsed.hostname, port), timeout=2):
                print(f"[+] BloodHound CE listener tayyor: {parsed.hostname}:{port}")
                return True
        except OSError:
            time.sleep(2)
    print("[!] BloodHound CE 180 soniyada portni ochmadi.")
    return False


def command_doctor(_: argparse.Namespace) -> int:
    commands = ["nmap", "ldapsearch", "smbclient", "rpcclient", "enum4linux-ng", "smbmap",
                "nxc", "netexec", "crackmapexec", "cme",
                "rpcdump.py", "GetADUsers.py", "bloodhound-python", "GetNPUsers.py",
                "GetUserSPNs.py", "evil-winrm", "certipy", "kerbrute"]
    print("NecroTree dependency check (optional tools may be absent):")
    for command in commands:
        path = shutil.which(command)
        print(f"  {'OK  ' if path else 'MISS'} {command:<20} {path or ''}")
    print(f"  {'OK  ' if BH_CLI.exists() else 'MISS'} {'bloodhound-cli':<20} {BH_CLI}")
    return 0


def ask_yes_no(question: str, default: bool = False) -> bool:
    suffix = "[Y/n] " if default else "[y/N] "
    answer = input(question + " " + suffix).strip().lower()
    if not answer:
        return default
    return answer in {"y", "yes", "ha"}


def choose_guided_run() -> int:
    target = input("Target IP/hostname: ").strip()
    domain = input("AD domain (masalan red1.local): ").strip()
    if not domain:
        print("AD domain bo‘sh bo‘lmasligi kerak.")
        return 2
    username = input("Username (anonim enum uchun bo‘sh qoldiring): ").strip() or None
    all_ports = ask_yes_no("TCP 1–65535 to‘liq scan qilinsin?", False)
    udp = ask_yes_no("Qo‘shimcha UDP portlari tekshirilsinmi?", False)
    download = ask_yes_no("O‘qiladigan oddiy SMB share’lar yig‘ilsinmi?", False)
    roast = True
    bloodhound = bool(username)
    if username:
        roast = ask_yes_no("AS-REP/Kerberoast auditini qo‘shilsinmi?", True)
        bloodhound = ask_yes_no("BloodHound collection qilinsinmi?", True)
    ns = argparse.Namespace(target=target, domain=domain, dc_host=None, username=username,
        name=None, all_ports=all_ports, udp=udp, download_shares=download,
        roast=roast, bloodhound=bloodhound, upload_url=None, bh_username=None,
        insecure_tls=False)
    return command_run(ns)


def show_recent_run() -> None:
    runs = sorted((p for p in RUNS.iterdir() if p.is_dir()), key=lambda p: p.name, reverse=True) if RUNS.exists() else []
    if not runs:
        print("Hali NecroTree run natijasi yo‘q.")
        return
    for index, path in enumerate(runs[:20], 1):
        print(f"{index:>2}. {path.name}")
    answer = input("Ko‘rish uchun raqam (Enter — qaytish): ").strip()
    if not answer:
        return
    try:
        chosen = runs[int(answer) - 1]
    except (ValueError, IndexError):
        print("Raqam mos kelmadi.")
        return
    summary = chosen / "SUMMARY.md"
    if not summary.exists():
        print(f"Summary topilmadi: {summary}")
    elif shutil.which("less"):
        subprocess.run(["less", "-R", str(summary)], check=False)
    else:
        print(summary.read_text(encoding="utf-8", errors="replace"))


def write_triage(outdir: Path, target: str, ports: list[int], users: set[str],
                 share_dirs: list[Path], archive: Path | None) -> None:
    """Create a compact, evidence-linked checklist from this run's results."""
    actions: list[tuple[str, str]] = []
    if 445 in ports:
        actions.append(("SMB", "`smb-share-permissions.txt` va `smb-auth-shares.txt`ni ko‘ring; yig‘ilgan fayllar `shares/` ichida."))
    if {389, 636, 3268, 3269} & set(ports):
        actions.append(("LDAP/AD", "`ldap-*-users.txt`, `ldap-*-groups.txt`, `ldap-*-gmsa-accounts.txt`, `ldap-*-delegation.txt`, `ldap-*-admincount-objects.txt` va `ldap-*-laps-password-configured.txt`ni ko‘rib chiqing."))
    if 88 in ports:
        actions.append(("Kerberos", "`users.txt`, `asrep-hashes.txt` va `kerberoast.hashes` bor-yo‘qligini tekshiring; hashlarni faqat ruxsatli offline auditga ishlating."))
    if {80, 443, 8080, 8443} & set(ports):
        actions.append(("Web", "`http-*.txt` hamda Nmap service/script natijasini ko‘rib, web host nomi va qo‘shimcha virtual hostlarni tekshiring."))
    if {5985, 5986} & set(ports):
        actions.append(("WinRM", "Ruxsatli topilgan credential bilan alohida `necro shell` sessiyasini ko‘rib chiqing."))
    if 1433 in ports:
        actions.append(("MSSQL", "`nmap-tcp.txt` natijasini ko‘rib, SPN va topilgan credentiallar bilan ruxsatli autentifikatsiya tekshiruvini rejalang."))
    adcs = outdir / "adcs-certipy-find.txt"
    if adcs.exists():
        actions.append(("AD CS", "`adcs-certipy-find.txt` ichidagi CA/template va ESC natijalarini ko‘rib chiqing."))
    if archive and archive.exists():
        actions.append(("BloodHound", f"Graph collection tayyor: `{archive.name}`. CE Explorer’da shortest paths va ACL edge’larni ko‘ring."))
    if share_dirs:
        actions.append(("Share artifactlari", "`share-artifact-index.md`dagi fayl yo‘llarini tekshiring; indeks secret qiymatlarini ataylab ko‘rsatmaydi."))
    lines = ["# NecroTree triage", "", f"- Target: `{target}`",
             f"- Open TCP: `{', '.join(map(str, ports)) or 'none / scan failed'}`",
             f"- Usernames: `{len(users)}`", "", "## Birinchi ko‘riladigan joylar", ""]
    if actions:
        lines.extend(f"{i}. **{title}:** {body}" for i, (title, body) in enumerate(actions, 1))
    else:
        lines.append("Port yoki AD artefact topilmadi; `nmap-tcp.txt` va mavjud protocol loglarini ko‘ring.")
    lines.extend(["", "Bu triage yo‘riqnoma, avtomatik eksploit emas. Har bir natijani manba logi bilan tekshiring.", ""])
    write_text(outdir / "TRIAGE.md", "\n".join(lines))


def command_tui(_: argparse.Namespace) -> int:
    """Friendly terminal menu; the normal argument-based CLI remains available."""
    while True:
        print("\n╭──────────────────────────────────────╮")
        print("│ NecroTree · AD lab navigator         │")
        print("├──────────────────────────────────────┤")
        print("│ 1  Guided AD enumeration             │")
        print("│ 2  Check tools                       │")
        print("│ 3  Open recent run summary           │")
        print("│ 4  Start BloodHound CE               │")
        print("│ 5  Stop BloodHound CE                │")
        print("│ 6  Open Evil-WinRM shell             │")
        print("│ 0  Exit                              │")
        print("╰──────────────────────────────────────╯")
        choice = input("Tanlang: ").strip()
        if choice == "0":
            return 0
        if choice == "1":
            choose_guided_run()
        elif choice == "2":
            command_doctor(argparse.Namespace())
        elif choice == "3":
            show_recent_run()
        elif choice in {"4", "5"}:
            command_bh(argparse.Namespace(action="start" if choice == "4" else "stop"))
        elif choice == "6":
            command_shell(argparse.Namespace(target=input("Target IP/hostname: ").strip(),
                username=input("Username: ").strip(), realm=input("Realm (bo‘sh — skip): ").strip() or None,
                port=5985))
        else:
            print("Tanlovni menyudagi raqamlardan kiriting.")


def command_run(ns: argparse.Namespace) -> int:
    target = validate_target(ns.target)
    confirm_scope(target)
    run_label = ns.name or input("Natija subfolder nomi (faqat runs/ ichida): ").strip()
    if not run_label:
        run_label = target
    outdir = make_run(target, run_label)
    print(f"\nNecroTree natija papkasi: {outdir}")
    found_ports = tcp_scan(target, outdir, ns.udp, ns.all_ports)
    print(f"\n[+] Ochilgan TCP portlar: {', '.join(map(str, found_ports)) or 'topilmadi / scan muvaffaqiyatsiz'}")
    service_enum(target, ns.domain, found_ports, outdir)
    ldap_scheme = "ldaps" if 636 in found_ports and 389 not in found_ports else "ldap"
    users = set(anonymous_enum(target, outdir, ns.domain, ldap_scheme))
    archive: Path | None = None
    share_dirs: list[Path] = []
    if ns.username:
        password = getpass.getpass("AD hisob paroli (bu faylga saqlanmaydi): ")
        share_dirs = credential_enum(target, ns.domain, ns.username, password, outdir, users,
                                     ldap_scheme, ns.download_shares)
        users = kerberos_user_enum(target, ns.domain, users, outdir)
        if ns.roast:
            asrep_audit(target, ns.domain, users, outdir)
            kerberoast_audit(target, ns.domain, ns.username, password, outdir)
        adcs_audit(target, ns.domain, ns.username, password, found_ports, ns.dc_host, outdir)
        if ns.bloodhound:
            archive = bloodhound_collect(target, ns.domain, ns.username, password, ns.dc_host, outdir)
        del password
    else:
        users = kerberos_user_enum(target, ns.domain, users, outdir)
        if ns.roast or ns.bloodhound:
            print("[!] AS-REP audit username list bilan ishlaydi; Kerberoast/BloodHound uchun --username kerak.")
        if ns.roast:
            asrep_audit(target, ns.domain, users, outdir)

    write_triage(outdir, target, found_ports, users, share_dirs, archive)
    summary = ["# NecroTree run", "", f"- Target: `{target}`", f"- Domain: `{ns.domain or 'unknown'}`",
        f"- Time (UTC): `{datetime.now(timezone.utc).isoformat(timespec='seconds')}`",
        f"- Open TCP: `{', '.join(map(str, found_ports)) or 'none/scan failed'}`",
        f"- Usernames collected: `{len(users)}`", f"- Downloaded SMB shares: `{len(share_dirs)}`",
        f"- Passwords: not recorded", "",
        "## Files", *[f"- `{p.name}`" for p in sorted(outdir.iterdir()) if p.is_file()], ""]
    write_text(outdir / "SUMMARY.md", "\n".join(summary))
    secure_tree(outdir)
    if archive and ns.upload_url:
        bh_user = ns.bh_username or input("BloodHound CE username (usually admin): ").strip()
        bh_pass = getpass.getpass("BloodHound CE paroli: ")
        if ensure_local_bloodhound(ns.upload_url):
            bloodhound_upload(archive, ns.upload_url, bh_user, bh_pass, not ns.insecure_tls)
        del bh_pass
    elif archive:
        print(f"\nManual ingest: {archive}")
        print("BloodHound CE > Administration > Data Collection > File Ingest > Upload File(s)")
        print("Explorer: http://127.0.0.1:8080/ui/explore")
    print(f"\n[+] Tugadi. Hisobot: {outdir / 'SUMMARY.md'}")
    return 0


def command_shell(ns: argparse.Namespace) -> int:
    target = validate_target(ns.target)
    confirm_scope(target)
    if not shutil.which("evil-winrm"):
        print("evil-winrm topilmadi. AD-Tools ichidagi PATH launcher’ini tekshiring.")
        return 127
    argv = ["evil-winrm", "-i", target, "-u", ns.username]
    if ns.realm:
        argv.extend(["-r", ns.realm])
    if ns.port:
        argv.extend(["-P", str(ns.port)])
    # The supported Evil-WinRM CLI prompts interactively if -p is omitted.
    return run_interactive("Evil-WinRM interaktiv shell", argv, ROOT)


def command_bh(ns: argparse.Namespace) -> int:
    action = "up" if ns.action == "start" else "down"
    if not BH_CLI.exists():
        print(f"bloodhound-cli topilmadi: {BH_CLI}")
        return 127
    return subprocess.run([str(BH_CLI), action], check=False).returncode


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="necro", description="Ruxsatli AD/lab uchun NecroTree enumeratori")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("tui", help="interaktiv terminal menyusini ochish").set_defaults(func=command_tui)
    sub.add_parser("doctor", help="mavjud tool’larni tekshirish").set_defaults(func=command_doctor)
    run = sub.add_parser("run", help="bitta AD hostni TCP/UDP, anonim va credential bilan enumeratsiya qilish")
    run.add_argument("target", help="bitta IP yoki DC hostname; CIDR/range qabul qilinmaydi")
    run.add_argument("-d", "--domain", required=True, help="AD DNS domeni, masalan red1.local")
    run.add_argument("--dc-host", help="DC FQDN; BloodHound DNS discovery uchun ixtiyoriy")
    run.add_argument("-u", "--username", help="credentialed enum/roast/collector uchun user")
    run.add_argument("--name", help="natija subfolder nomi; berilmasa dastur so‘raydi")
    run.add_argument("--udp", action="store_true", help="AD UDP xizmatlari uchun qo‘shimcha scan")
    run.add_argument("--all-ports", action="store_true", help="Nmap bilan TCP 1–65535 portlarni to‘liq scan qilish")
    run.add_argument("--download-shares", action="store_true",
                     help="maxsus bo‘lmagan, foydalanuvchi o‘qiy oladigan SMB share’larni runs ichiga yig‘ish")
    run.add_argument("--no-roast", dest="roast", action="store_false", help="AS-REP/Kerberoast auditini o‘tkazib yuborish")
    run.add_argument("--no-bloodhound", dest="bloodhound", action="store_false", help="BloodHound.py collection’ni o‘tkazib yuborish")
    run.add_argument("--upload-url", help="ZIP’ni BloodHound CE’ga yuborish; localhost CE bo‘lsa avval bloodhound-cli up qilinadi")
    run.add_argument("--bh-username", help="BloodHound CE API username; parol baribir yashirin so‘raladi")
    run.add_argument("--insecure-tls", action="store_true", help="faqat self-signed HTTPS lab CE uchun TLS tekshiruvini o‘chirish")
    run.set_defaults(func=command_run, roast=True, bloodhound=True)
    shell = sub.add_parser("shell", help="aniq user so‘rovi bilan interaktiv Evil-WinRM shell")
    shell.add_argument("target")
    shell.add_argument("-u", "--username", required=True)
    shell.add_argument("-r", "--realm", help="Kerberos realm; masalan RED1.LOCAL")
    shell.add_argument("-P", "--port", type=int, default=5985)
    shell.set_defaults(func=command_shell)
    bh = sub.add_parser("bloodhound", help="local BloodHound CE stack boshqaruvi")
    bh.add_argument("action", choices=["start", "stop"])
    bh.set_defaults(func=command_bh)
    return parser


def main() -> int:
    parser = build_parser()
    ns = parser.parse_args()
    try:
        if ns.command is None:
            return int(command_tui(ns))
        return int(ns.func(ns))
    except KeyboardInterrupt:
        print("\nTo‘xtatildi; mavjud natijalar saqlanib qoldi.", file=sys.stderr)
        return 130
    except ValueError as exc:
        parser.error(str(exc))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
