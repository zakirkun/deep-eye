# Attack Chain Knowledge Base

Behavior-level attack chains for Deep Eye. Each YAML file maps one plausible
multi-stage attack path against a named technology to the ATT&CK techniques and
telemetry that would reveal it, so detections and hardening advice can be tied to
realistic sequences instead of isolated check findings.

Schema, enums and validation rules: [`docs/ATTACK_CHAINS.md`](../../docs/ATTACK_CHAINS.md).

## Authorized use only

Every entry sets `safety.authorization: required` (or `recommended`) and
`safety.weaponized: false`. Entries describe attacker behavior and defensive
observables only:

- No payloads, exploit code, shellcode, or command lines.
- No credentials, tokens, or keys.
- No target lists, hostnames, or IP addresses.
- No operational mechanics beyond what the cited public advisory already states.

Use against systems you own or are explicitly authorized to test.

## Layout

One file per chain, `data/attack_chains/<category>/ac-NNNN-<slug>.yaml`, with
`NNNN` sequential across the corpus and `<slug>` matching the filename stem. Files
are self-contained; there are no includes or cross-file references.

## Corpus

| Category | Entries |
|---|---|
| `web-framework` | 19 |
| `cloud` | 13 |
| `database` | 12 |
| `vpn-edge` | 11 |
| `web-server` | 10 |
| `ci-cd` | 10 |
| `container` | 10 |
| `collaboration` | 8 |
| `crypto-identity` | 8 |
| `network` | 8 |
| `desktop` | 6 |
| `supply-chain` | 6 |
| `ai-llm` | 6 |
| `mobile` | 4 |
| `recon` | 4 |
| **Total** | **135** |

82 distinct CVEs appear across the corpus. Chains whose subject is a behavior
rather than a product defect (phishing, SMB relay, BGP hijack, token abuse,
agentic AI abuse) carry an empty `cve_ids` and cite vendor or framework
documentation instead.

## Invariants

- `id` unique and equal to the filename stem.
- `(tech_stack[0].product, sorted(cve_ids))` unique corpus-wide, so two chains may
  share a product only with disjoint CVE sets.
- `stages` covers at least `recon`, `initial-access`, `execution`.
- `safety.weaponized` is `false`; `authorization` is `required` or `recommended`.
- At least one `https://` reference per entry; CVE references point at
  `https://nvd.nist.gov/vuln/detail/<CVE>`.

## Validation

```bash
cargo test -p deep-eye-engine --locked --test attack_chains_tests
deep-eye vulndb chains   # prints count and per-file parse/validation errors
```

`AttackChainKb::load_default()` parses every file and collects per-file problems
in `errors`; `default_corpus_loads_when_present` asserts the corpus is non-empty,
error-free, and at least 100 entries.

## Query

```rust
let kb = deep_eye_engine::attack_chains::AttackChainKb::load_default()?;
kb.by_tech("Spring Framework");
kb.by_cve("CVE-2022-22965");
kb.by_category(Category::Cloud);
kb.by_attack_technique("T1190");
```

CLI: `deep-eye vulndb chains [--tech X] [--cve Y] [--category Z]`.
