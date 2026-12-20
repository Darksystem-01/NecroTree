# Tooling references

NecroTree invokes the already installed programs through their public CLI interfaces. It does not vendor or copy their source code. Their output, option names, and roles were checked against the local installation and upstream documentation/source entrypoints.

| Component | Use in NecroTree | Upstream reference |
|---|---|---|
| Nmap | TCP/UDP service discovery and version/script scan | [Nmap Reference Guide](https://nmap.org/book/man.html) |
| BloodHound.py | Linux LDAP/SMB/RPC collection into JSON/ZIP | [dirkjanm/BloodHound.py](https://github.com/dirkjanm/BloodHound.py) |
| SharpHound CE | Recommended Windows-side collection fallback | [SpecterOps/SharpHound](https://github.com/SpecterOps/SharpHound) |
| BloodHound CE | Optional API ingest and graph exploration | [CE Quickstart](https://github.com/specterops/bloodhound-docs/blob/main/docs/get-started/quickstart/community-edition-quickstart.mdx), [API guide](https://bloodhound.specterops.io/integrations/bloodhound-api/working-with-api) |
| Impacket | GetNPUsers AS-REP and GetUserSPNs Kerberoast audit | [fortra/impacket](https://github.com/fortra/impacket) |
| Certipy | AD CS CA/template discovery and vulnerability checks | [ly4k/Certipy](https://github.com/ly4k/Certipy) |
| Kerbrute | Low-rate, safe-mode Kerberos username validation | [ropnop/kerbrute](https://github.com/ropnop/kerbrute) |
| enum4linux-ng | Anonymous and authenticated SMB/RPC enumeration | [cddmp/enum4linux-ng](https://github.com/cddmp/enum4linux-ng) |
| smbclient / rpcclient | SMB shares and RPC domain metadata | [Samba documentation](https://www.samba.org/samba/docs/current/man-html/) |
| smbmap | Authenticated SMB share permission listing | [ShawnDEvans/smbmap](https://github.com/ShawnDEvans/smbmap) |
| NetExec | Optional authenticated SMB share access checks | [SMB share enumeration docs](https://www.netexec.wiki/smb-protocol/enumeration/enumerate-shares-and-access) |
| Evil-WinRM | Explicitly requested interactive WinRM client | [Hackplayers/evil-winrm](https://github.com/Hackplayers/evil-winrm) |
| PowerView / PowerSploit | Existing Windows-side reference in the user’s AD-Tools tree | [PowerSploit](https://github.com/PowerShellMafia/PowerSploit) |
| Windows LAPS / gMSA | Detection-only LDAP queries for configured LAPS systems and gMSA objects | [LAPS schema](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-technical-reference), [gMSA overview](https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/service-accounts) |

## Research notes

- NetExec documents `--shares` access checks and `READ` / `WRITE` filters. NecroTree keeps SMBMap as the installed fallback, and uses the Python module wrapper for optional NetExec so its password is not placed in the OS process arguments.
- Nmap `-sV` can identify service versions on nonstandard ports, so the optional full TCP scan retains version and default-script detection.
- Samba documents that `smbclient` needs `recurse` enabled for recursive `mget`; share collection uses that behavior and writes only below the current run directory.
- BloodHound CE uses dedicated collectors for AD graph data. NecroTree keeps its existing BloodHound.py collection and CE ingest option rather than treating LDAP output as a substitute for graph edges.
- LAPS queries are deliberately detection-only: they request computer names and OS fields, not password attributes. gMSA discovery is based on the documented `msDS-GroupManagedServiceAccount` object class.
- AD schema follow-up: [Microsoft LAPS schema and rights](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-technical-reference) and [Microsoft gMSA overview](https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/service-accounts).

Local reference material includes `~/Downloads/AD-Tools/COMMANDS.md`, the AD enumeration cheatsheet PDF in `~/Downloads`, and the existing tool/source directories under `~/Downloads/AD-Tools/HTB-Academy-Tools/sources/`, `PowerSploit/`, `windapsearch/`, `SharpHound/`, and `BloodHoundCE/`. NecroTree uses normal command execution instead of adapting source code, so each upstream project keeps its original license and update path.

## Source-level interface review

- BloodHound.py’s local `bloodhound/__init__.py` parser confirms `-u`, `-p`, `-d`, `-ns`, `-dc`, `-c`, `--zip`, and output-prefix behavior. NecroTree calls the Python entrypoint with a stdin-fed secret placeholder, then writes collector output in the run directory.
- Impacket’s `rpcdump.py`, `GetADUsers.py`, `GetNPUsers.py`, and `GetUserSPNs.py` entrypoints were checked for target syntax and authentication options. The password wrapper substitutes a placeholder in-process after spawning, keeping it out of OS process arguments. Hash-producing output is stored with mode 0600.
- Certipy’s `entry.py` and `lib/target.py` show the `find` command and hidden password prompt behavior. NecroTree supplies the password through stdin and writes only the scan output.
- enum4linux-ng’s `-A` / `-oA` paths, smbmap’s `--prompt` / recursive `-r` options, and Evil-WinRM’s hidden password prompt were checked. The shell is a separate explicit command; it is never opened as part of enumeration.
- The upstream projects’ licenses remain in the source tree under `HTB-Academy-Tools/sources/`; this repository does not copy their implementation files.

The official `bloodhound-cli` manages local BloodHound containers; it is not used as an upload client. ZIP ingest uses BloodHound CE’s API endpoints. If automatic ingest is unavailable, import the ZIP from **Administration → Data Collection → File Ingest** in the CE UI.
