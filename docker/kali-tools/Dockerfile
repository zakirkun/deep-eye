# Curated authorized-use pentest toolset image (Kali Rolling).
# Tools NOT needed on host: run all external pentest binaries through this container.
# Build: scripts/build-kali-tools.sh (or: docker build -t deep-eye/kali-tools:latest -f docker/kali-tools/Dockerfile .)
FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Curated P0/P1 toolset verified available in kali-rolling apt as of build time.
# Keep this list explicit; no full metapackage (kali-linux-everything) by design.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        jq \
        openssl \
        bind9-dnsutils \
        nmap \
        httpx-toolkit \
        nuclei \
        subfinder \
        naabu \
        testssl.sh \
        nikto \
        ffuf \
        gobuster \
        sqlmap \
        whatweb \
        wafw00f \
        seclists \
    && apt-get purge -y --auto-remove \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 10001 -s /usr/sbin/nologin tooluser

# Wordlists exposed read-only from container; host needs none.
# SecLists is at /usr/share/seclists; /wordlists symlink for stable adapter path.
RUN mkdir -p /output /work /wordlists /home/tooluser/.config /home/tooluser/.cache \
    && ln -s /usr/share/seclists /wordlists/kali \
    && chown -R tooluser:tooluser /output /work /home/tooluser \
    && chmod 0755 /output /work

# httpx-toolkit installs /usr/bin/httpx-toolkit to avoid clashing with Python httpx
RUN ln -s /usr/bin/httpx-toolkit /usr/local/bin/httpx

USER 10001:10001
WORKDIR /work
ENTRYPOINT []
CMD ["bash", "-lc", "echo 'deep-eye kali-tools image; pass a tool command, e.g. nmap --version'"]

LABEL org.opencontainers.image.title="deep-eye-kali-tools" \
      org.opencontainers.image.description="Curated Kali Rolling tool runtime for Deep Eye container-backed tools" \
      org.opencontainers.image.licenses="Various (GPL/BSD/MIT per package; see /usr/share/doc/*/copyright)"
