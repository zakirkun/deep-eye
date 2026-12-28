# Curated authorized-use pentest + defensive toolset image (Kali Rolling).
# Build: scripts/build-kali-tools.sh
FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Every package below was verified to exist in kali-rolling with
# `apt-cache policy` + `apt-get install -s` before being added (see docs/KALI_DOCKER.md).
# Explicit list by design: no kali-linux-everything metapackage, no host binaries.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        adb afflib-tools aide aircrack-ng apktool arp-scan bind9-dnsutils binwalk bully \
        ca-certificates cadaver certipy-ad cewl chkrootkit chntpw clamav cmseek commix crunch \
        curl dc3dd ddrescue dex2jar dirb dirsearch dnsenum dnsmap dnsrecon dnsx dsniff \
        enum4linux enum4linux-ng ettercap-text-only ewf-tools fastboot feroxbuster ffuf fierce \
        file foremost fping gddrescue gitleaks gobuster gospider gpp-decrypt grype h8mail \
        hakrawler hashcat hashdeep hcxdumptool hcxtools hping3 httpx-toolkit hydra ifuse \
        impacket-scripts jadx joomscan jq kismet krb5-user kubectl ldap-utils \
        libimage-exiftool-perl libimobiledevice-utils libplist-utils lynis masscan medusa mitm6 \
        mitmproxy naabu nbtscan ncat ncrack netdiscover netexec ngrep nikto nmap nuclei openssl \
        photorec pixiewps proxychains4 python3-yara qsreplace radare2 reaver regripper \
        responder rizin rkhunter rmlint scalpel sherlock sigma-cli sleuthkit smbclient smbmap \
        socat sqlmap sslscan sslsplit sslstrip sslyze subfinder subjack sublist3r tcpdump \
        tcpflow testdisk testssl.sh theharvester tlssled traceroute tshark unzip wafw00f wfuzz \
        whatweb whois wifite wpscan xsser xsstrike xxd xz-utils yara zip \
        amass arjun assetfinder bandit bettercap bloodhound.py cargo-audit chainsaw chisel \
        cosign crlfuzz dalfox dnsgen evil-winrm exploitdb freerdp3-x11 gdb gowitness httprobe \
        katana knockpy ligolo-ng massdns metagoofil mtr plaso recon-ng snort sprayhound \
        sshuttle suricata syft trufflehog trivy wapiti zmap arping spiderfoot zaproxy nodejs npm python3.13 python3.13-venv \
        patator paramspider skipfish httpie swaks smtp-user-enum ike-scan onesixtyone \
        bloodyad coercer krbrelayx kerberoast azurehound cloud-enum pacu s3scanner peirates \
        skopeo hashid checksec findomain seclists \
    && apt-get purge -y --auto-remove \
    && rm -rf /var/lib/apt/lists/* /usr/share/doc/* /usr/share/man/* /usr/share/locale/* /var/cache/* \
    && useradd -m -u 10001 -s /usr/sbin/nologin tooluser

# Wordlists: kali `wordlists` + SecLists (~1.9 GB) at /usr/share/seclists.
RUN mkdir -p /output /work /wordlists /home/tooluser/.config /home/tooluser/.cache \
    && ln -s /usr/share/wordlists /wordlists/kali \
    && ln -s /usr/share/seclists /wordlists/seclists \
    && chown -R tooluser:tooluser /output /work /home/tooluser \
    && chmod 0755 /output /work

# Package/binary name mismatches (recorded in docs/KALI_DOCKER.md):
#   httpx-toolkit -> httpx CLI, testssl.sh already installs `testssl`, certipy-ad -> certipy,
#   sigma-cli -> sigma, responder lives in /usr/sbin, gddrescue -> dd_rescue,
#   exploitdb installs searchsploit, bloodhound.py installs bloodhound-python.
RUN ln -s /usr/bin/httpx-toolkit /usr/local/bin/httpx \
    && ln -s /usr/bin/certipy-ad /usr/local/bin/certipy \
    && ln -s /usr/bin/sigma-cli /usr/local/bin/sigma \
    && ln -s /sbin/responder /usr/local/bin/Responder

# Tools that ship no `--version` and exit non-zero on it still work; the smoke
# test only asserts the binary is present and executable.

# nmap ships file capabilities (cap_net_admin/net_raw) which make exec fail under
# `--cap-drop ALL`. Strip them so unprivileged connect scans work in the hardened
# runtime; raw/syn scans require the operator to explicitly grant NET_RAW.
RUN setcap -r /usr/lib/nmap/nmap 2>/dev/null || true

# Verified MCP servers (stdio). semgrep-mcp 0.9.0 (PyPI) and mcp-nmap-server 1.0.1 (npm).
# Python 3.13 + pydantic 2.11.7 required: semgrep-mcp 0.9.0 pins mcp 1.12.2,
# which breaks with pydantic >=2.12 / Python 3.14.
RUN python3.13 -m venv /opt/mcp/semgrep \
    && /opt/mcp/semgrep/bin/pip install --no-cache-dir semgrep-mcp==0.9.0 pydantic==2.11.7 \
    && npm install -g mcp-nmap-server@1.0.1 \
    && npm cache clean --force \
    && rm -rf /root/.cache /tmp/*

ENV PATH="/opt/mcp/semgrep/bin:${PATH}"
USER 10001:10001
WORKDIR /work
ENTRYPOINT []
CMD ["bash", "-lc", "echo 'deep-eye kali-tools image; pass a tool command, e.g. nmap --version'"]

LABEL org.opencontainers.image.title="deep-eye-kali-tools" \
      org.opencontainers.image.description="Curated Kali Rolling pentest and defensive tool runtime for Deep Eye container-backed tools" \
      org.opencontainers.image.licenses="Various (GPL/BSD/MIT/Apache per package; see /usr/share/doc/*/copyright)"
