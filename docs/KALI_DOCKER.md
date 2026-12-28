# Kali Docker Sandbox

All external pentest/defensive binaries run **only** inside this image. The host needs
Docker; it never needs (or gets) any of these tools installed.

- Image: `deep-eye/kali-tools:latest` (~7.5 GB on-disk / ~1.9 GB compressed content, built from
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

## Docker/container status
```bash
deep-eye tools status                # JSON: CLI, daemon, image, container states
deep-eye onboard --start-docker      # start bundled SearXNG, then show status
```
Status probes never make onboarding fail; missing Docker/daemon/image are
reported as warnings. Onboarding and the interactive console automatically build
the Kali image when it is missing and start the `deep-eye-kali-tools` container
when it is not running. `DEEP_EYE_DOCKER_BIN` overrides the Docker binary (used by
offline tests with a fake script). Container variables can be set during
onboarding with `--env KEY=VALUE` (stored in `.env`, referenced in YAML as
`${KEY}`).

## Tool registry (190 tools)

Every entry lives in `crates/deep-eye-tools/src/registry/<category>.rs` and is
registered in the module registry as `container_<name>`. Package names were verified
with `apt-cache policy` and `apt-get install -s` against `kali-rolling`; the smoke
suite confirms each binary exists and its version flag runs under the hardened flags.

| Category | Tools |
|---|---|
| recon | whois, dig, dnsrecon, dnsenum, dnsmap, fierce, sublist3r, dnsx, subfinder, theharvester, h8mail, sherlock, cmseek, nbtscan, masscan, arp-scan, netdiscover, fping, traceroute, hping3, amass, assetfinder, httprobe, dnsgen, knockpy, recon-ng, spiderfoot, metagoofil, massdns, paramspider, findomain |
| web | httpx, nuclei, nikto, whatweb, wafw00f, ffuf, wfuzz, gobuster, feroxbuster, dirb, dirsearch, wpscan, joomscan, commix, xsstrike, xsser, sqlmap, gospider, hakrawler, qsreplace, subjack, cadaver, sslstrip, mitmproxy, arjun, dalfox, katana, wapiti, crlfuzz, gowitness, zaproxy, skipfish |
| network | nmap, naabu, socat, ncat, dsniff, ettercap, proxychains4, mtr, zmap, arping, bettercap, chisel, ligolo-ng, sshuttle, freerdp3, swaks, smtp-user-enum, ike-scan, onesixtyone |
| active_directory | enum4linux, enum4linux-ng, smbclient, smbmap, nxc, responder, mitm6, kinit, ldapsearch, gpp-decrypt, certipy, impacket-GetNPUsers, bloodhound-python, evil-winrm, bloodyad, coercer, krbrelayx, kerberoast |
| tls | openssl, testssl, sslscan, sslyze, tlssled, sslsplit |
| cloud | kubectl, azurehound, cloud-enum, pacu, s3scanner, peirates |
| supply_chain | grype, gitleaks, trivy, syft, cosign, cargo-audit, bandit, skopeo |
| forensics | fls, dc3dd, ddrescue, foremost, scalpel, ewfinfo, affinfo, chntpw, regripper, binwalk, file, xxd, exiftool, testdisk, photorec, rmlint, hashdeep, tshark, tcpdump, tcpflow, ngrep, plaso, chainsaw |
| malware | yara, radare2, rizin, clamscan, sigma, gdb |
| hardening | lynis, chkrootkit, rkhunter, aide, suricata, zeek, snort |
| credentials | hashcat, hydra, medusa, ncrack, crunch, cewl, trufflehog, sprayhound, patator |
| wireless | aircrack-ng, wifite, reaver, bully, pixiewps, hcxdumptool, hcxpcapngtool, kismet |
| mobile | adb, fastboot, apktool, jadx, d2j-dex2jar, ideviceinfo, ifuse, plistutil |
| utility | curl, jq, zip, unzip, xz, searchsploit, httpie, hashid, checksec |

Network requirement is per tool (`needs_network`); offline tools run with
`--network none`. Container-only: there is **no host-binary fallback**.

## Wordlists

- SecLists is installed from kali-rolling (`seclists` package, ~1.9 GB) at
  `/usr/share/seclists`, symlinked at `/wordlists/seclists` alongside
  `/wordlists/kali`.
- Pass container paths to tools, e.g.
  `/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt`.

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
scripts/smoke-kali-tools.sh      # full presence smoke (reads `deep-eye tools list`)
```

Run the smoke script after any Dockerfile or registry change; it verifies every
registered binary is present and its version/help command runs under
`--network none --cap-drop ALL --read-only --user 10001`.

## Disk note

The image needs ~7.5 GB in the Docker data root (SecLists adds ~1.9 GB). If the root
filesystem is small, point Docker at a larger volume (`/etc/docker/daemon.json`
`"data-root"`) before building.
