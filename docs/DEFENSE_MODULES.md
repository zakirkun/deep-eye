# Defense modules

Blue-team analysis modules in `crates/deep-eye-engine/src/defense/`. All are
pure functions over caller-supplied artifacts (headers, responses, certificates,
log text, IOC feeds, config snapshots): no network I/O, safe offline and in
air-gapped environments. Findings use the canonical `findings::Vuln` contract;
typed reports derive `serde::Serialize`.

| Module | Entry points | Output |
|---|---|---|
| `headers` | `analyze(&[(String, String)])`, `analyze_raw(&str)` | `Vec<Vuln>` |
| `misconfig` | `Response { url, status, headers, body }`, `analyze`, `report` | `Vec<Vuln>`, `MisconfigReport` |
| `tls` | `inspect_der`, `inspect_pem`, `analyze_info`, `analyze_der`, `analyze_pem`, `now` | `CertificateInfo`, `Vec<Vuln>` |
| `forensics` | `auth_summary`, `analyze_auth`, `access_summary`, `analyze_access`, `edr_summary`, `analyze_edr`, `windows_events`, `analyze_windows`, `extract_iocs`, `refang` | summaries + `Vec<Vuln>` |
| `threat_intel` | `parse_feed_yaml`, `parse_stix`, `parse_misp`, `parse_any`, `match_text`, `analyze`, `technique` | `Indicator`, `IntelMatch`, `Vec<Vuln>` |
| `hardening` | `linux_ssh`, `linux_sysctl`, `web`, `database`, `container`, `windows`, `all` over a `Snapshot` | `HardeningReport` |
| `mappings` | `normalize_severity`, `attack_techniques`, `d3fend_hints`, `compliance_controls`, `sigma_rule`, `map` | `FindingMappings`, `SigmaRule` |
| `fixtures` | embedded constants | sanitized test data |

## headers

Checks HSTS (missing, no/zero/short max-age, no includeSubDomains), CSP
(missing, `unsafe-inline`, `unsafe-eval`, wildcard, frame protection),
`X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`,
COOP/CORP, and cookie flags (`Secure`, `HttpOnly`, `SameSite`, plus
`SameSite=None` without `Secure`).

## misconfig

Passive response review: directory listing, version disclosure
(`Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Generator`), debug/stack-trace
leaks, `.git`/`.env`/`wp-config`/private-key exposure, CORS wildcard (with and
without credentials), missing `nosniff`, missing `Cache-Control`, 5xx. Body is
capped at 64 KiB.

## tls

Hand-written DER parser: validity, subject/issuer CN, SAN DNS names, signature
algorithm OID, RSA modulus size, `basicConstraints` cA, self-signed. PEM input
is base64-decoded internally. No crypto dependency. Host matching supports one
leading `*.` wildcard. Checks: `expired`, `expiring_soon` (<30 days),
`not_yet_valid`, `weak_signature` (MD5/SHA-1), `weak_key` (<2048),
`modest_key` (<4096), `long_validity` (>398 days), `leaf_is_ca`, `self_signed`,
`hostname_mismatch`. Malformed input returns `None`, never panics.

## forensics

- **auth logs** (`sshd`/PAM): failed/successful counts, top source IPs and
  users, invalid users. Flags brute force (≥10 failures from one IP),
  invalid-user probing, failures followed by success.
- **web access logs** (common/combined): 4xx/5xx counts, top IPs, scanner user
  agents (sqlmap, nikto, nuclei, …), suspicious paths (traversal, `.git`,
  `.env`, union select, …).
- **EDR JSONL**: counts events, collects process fields, flags suspicious
  command markers (mimikatz, encoded PowerShell, certutil, …).
- **Windows event XML**: counts `<EventID>` values; flags 4625 bursts, 4672
  alongside 4624, 4688.
- **IOC extraction**: refangs `hxxp`, `[.]`, `[:]`, `[@]` then extracts IPv4,
  domains, URLs, SHA-256.

## threat_intel

Offline indicator handling. YAML feeds (`indicators:` list of strings or
`{value, technique, label}` maps), STIX 2.1 indicator patterns, MISP attribute
exports. `match_text` matches indicators against free text and collects the
associated ATT&CK techniques; `analyze` emits a `threat_intel.ioc_match`
finding. Built-in `technique(id)` table covers common defense-relevant
techniques.

## hardening

Declarative checklists evaluated against a `Snapshot` (`BTreeMap<String,
String>`: `sshd_config` directives, `sysctl` keys, nginx directives, DB
settings, container specs, Windows registry values). Each item returns
`Pass`/`Fail`/`Unknown` (absent key = unknown, not a failure). Profiles:
`linux-ssh`, `linux-sysctl`, `web`, `database`, `container`, `windows`.
`HardeningReport::findings()` converts failures to `Vuln`s; `score` is the
percent of known items passing.

## mappings

- `normalize_severity`: maps free-form labels (`moderate`, `severe`, …) to
  `Severity`.
- `attack_techniques`: keyword → ATT&CK technique.
- `d3fend_hints`: D3FEND countermeasures by finding namespace.
- `compliance_controls`: reuses `compliance::map_vuln` (PCI DSS, SOC 2, ISO 27001).
- `sigma_rule`: deterministic Sigma skeleton (SHA-256-derived UUID-like id),
  renderable with `to_yaml()`.

## Fixtures

`fixtures.rs` embeds `fixtures/*` via `include_str!`. All data is synthetic:
RFC 5737 documentation IP ranges, `example` domains, self-generated
certificates (good RSA-2048/SHA-256, expired, weak RSA-1024/SHA-1). No real
target data, no PII.

## Limitations

- Text parsing is heuristic; logs in non-standard formats yield few detections.
- TLS parsing reads common X.509 layouts (RSA/EC public keys, v3 extensions);
  unusual encodings may return `None`.
- Hardening profiles cover a representative subset of benchmarks (CIS
  L1-ish), not the full catalog.
- Sigma output is a skeleton for review, not a ready-to-deploy rule.
