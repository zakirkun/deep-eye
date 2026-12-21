# Kali Docker Sandbox

All external pentest/defensive binaries run **only** inside this image. The host needs
Docker; it never needs (or gets) any of these tools installed.

- Image: `deep-eye/kali-tools:latest` (~5.5 GB on-disk / ~1.4 GB compressed content, built from
  `docker/kali-tools/Dockerfile`, base `kalilinux/kali-rolling`)
- Non-root user `10001`, read-only root, `--cap-drop ALL`, `no-new-privileges`,
  `--network none` for offline work, per-run tmpfs for `/tmp`, `/work`,
  `/home/tooluser`.
- Runtime: `crates/deep-eye-tools/src/container.rs` (`ContainerRuntime`) builds an
  argv array (never a shell string), checks scope **before** spawning, enforces a
  timeout, caps output at 256 KiB/stream and redacts secrets.

## Building

```bash
scripts/build-kali-tools.sh          # build + category smoke test
docker compose -f docker/kali-tools/docker-compose.yml build
```

## Tool registry (129 tools)

Every entry lives in `crates/deep-eye-tools/src/registry/<category>.rs` and is
registered in the module registry as `container_<name>`. Package names were verified
with `apt-cache policy` and `apt-get install -s` against `kali-rolling`; the smoke
suite confirms each binary exists and its version flag runs under the hardened flags.

| Category | Tools |
|---|---|
| recon | whois, dig, dnsrecon, dnsenum, dnsmap, fierce, sublist3r, dnsx, subfinder, theharvester, h8mail, sherlock, cmseek, nbtscan, masscan, arp-scan, netdiscover, fping, traceroute, hping3 |
| web | httpx, nuclei, nikto, whatweb, wafw00f, ffuf, wfuzz, gobuster, feroxbuster, dirb, dirsearch, wpscan, joomscan, commix, xsstrike, xsser, sqlmap, gospider, hakrawler, qsreplace, subjack, cadaver, sslstrip, mitmproxy |
| network | nmap, naabu, socat, ncat, dsniff, ettercap, proxychains4 |
| active_directory | enum4linux, enum4linux-ng, smbclient, smbmap, nxc, responder, mitm6, kinit, ldapsearch, gpp-decrypt, certipy, impacket-GetNPUsers |
| tls | openssl, testssl, sslscan, sslyze, tlssled, sslsplit |
| cloud | kubectl |
| supply_chain | grype, gitleaks |
| forensics | fls, dc3dd, ddrescue, foremost, scalpel, ewfinfo, affinfo, chntpw, regripper, binwalk, file, xxd, exiftool, testdisk, photorec, rmlint, hashdeep, tshark, tcpdump, tcpflow, ngrep |
| malware | yara, radare2, rizin, clamscan, sigma |
| hardening | lynis, chkrootkit, rkhunter, aide |
| credentials | hashcat, hydra, medusa, ncrack, crunch, cewl |
| wireless | aircrack-ng, wifite, reaver, bully, pixiewps, hcxdumptool, hcxpcapngtool, kismet |
| mobile | adb, fastboot, apktool, jadx, d2j-dex2jar, ideviceinfo, ifuse, plistutil |
| utility | curl, jq, zip, unzip, xz |

Network requirement is per tool (`needs_network`); offline tools run with
`--network none`. Container-only: there is **no host-binary fallback**.

## Package/CLI name mismatches (symlinked in the Dockerfile)

| Package | CLI in image | Alias created |
|---|---|---|
| `httpx-toolkit` | `/usr/bin/httpx-toolkit` | `httpx` |
| `testssl.sh` | `/usr/bin/testssl` | none needed (binary name is `testssl`) |
| `certipy-ad` | `/usr/bin/certipy-ad` | `certipy` |
| `sigma-cli` | `/usr/bin/sigma-cli` | `sigma` |
| `responder` | `/usr/sbin/responder` | `Responder` |
| `ddrescue` | `/usr/bin/dd_rescue` | binary recorded as `dd_rescue` |
| `gddrescue` | `/usr/bin/ddrescue` | also installed; registry uses `dd_rescue` |
| `libimage-exiftool-perl` | `/usr/bin/exiftool` | — |
| `regripper` | `/usr/bin/regripper` | `rip.pl` is a legacy name; registry uses `regripper` |
| `theharvester` | `/usr/bin/theHarvester` | registry name `theharvester`, binary `theHarvester` |

`nmap` ships file capabilities (`cap_net_admin`, `cap_net_raw`) that make exec fail
under `--cap-drop ALL`; the Dockerfile strips them so unprivileged connect scans work.
Raw/SYN scans need an explicit `--cap-add NET_RAW`.

## Licenses

Mixed per package (GPL-2/3, BSD, MIT, Apache-2.0); each `/usr/share/doc/<pkg>/copyright`
is authoritative. Metasploit, Nessus, Burp Suite Pro and other licensed/restricted
products are intentionally **not** included.

## Smoke test

```bash
scripts/build-kali-tools.sh      # build + representative category smoke
scripts/smoke-kali-tools.sh      # full 129-tool presence smoke (reads `deep-eye tools list`)
```

Verified in the last build: all 129 registered binaries present, and version/help
commands run with zero failures under `--network none --cap-drop ALL --read-only
--user 10001`.

## Disk note

The image needs ~5.5 GB in the Docker data root. If the root filesystem is small,
point Docker at a larger volume (`/etc/docker/daemon.json` `"data-root"`) before
building.
