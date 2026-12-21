# Attack Chain Knowledge Base

Authorized-use, defensive-first knowledge base mapping real-world attack *patterns*
to CVE identifiers, technology stacks, ATT&CK techniques, detection and hardening.

**Not a weaponization toolkit.** Entries describe behavior, observables and
detection — never executable exploit code, payloads, credentials or target lists.

## Location and format

`data/attack_chains/<category>/*.yaml`, one chain per file, validated at load time
by `deep-eye-engine` (`attack_chains` module).

## Schema

```yaml
id: ac-0001-example                 # unique, `ac-NNNN-slug`
name: Human-readable chain name
category: web-framework             # see enum below
tech_stack:
  - product: Spring Framework       # required
    vendor: VMware                  # optional
    versions: ">=5.3.0 <5.3.18"     # optional range expression
cve_ids: [CVE-2022-22965]           # optional but usually present
prerequisites: [JDK 9+, Tomcat]     # environmental conditions
stages:
  - phase: recon                    # recon|initial-access|execution|persistence|
                                    # privilege-escalation|lateral-movement|impact
    summary: What the attacker observes or does (behavior, not code)
    observables: ["HTTP 200 on /actuator"]
detection:
  sigma_rules: ["Suspicious Webshell Write"]    # rule names/titles
  attack_techniques: [T1190, T1505.003]         # ATT&CK IDs
  log_sources: ["webserver access log"]
hardening: ["Upgrade to patched version"]
mitigation: ["WAF virtual patch"]
references:                                  # >= 1 public https URL
  - https://nvd.nist.gov/vuln/detail/CVE-2022-22965
safety:
  authorization: required                    # required|recommended
  weaponized: false                          # must be false
  notes: Behavior-level mapping only.
```

Enums:
- `category`: `recon`, `web-framework`, `web-server`, `ci-cd`, `collaboration`,
  `vpn-edge`, `cloud`, `container`, `database`, `crypto-identity`, `network`,
  `desktop`, `supply-chain`, `mobile`, `ai-llm`.
- `stages[].phase`: `recon`, `initial-access`, `execution`, `persistence`,
  `privilege-escalation`, `lateral-movement`, `impact`.
- `attack_techniques`: `T####` or `T####.###`.

## Validation

`cargo test -p deep-eye-engine --locked attack_chains` enforces: schema, unique ids,
category/phase enums, non-empty stages, CVE format, `safety.weaponized == false`,
`authorization` in {required, recommended}, at least one https reference, no
duplicate (tech_stack, cve) pairs across the corpus.

## Query

```rust
let kb = deep_eye_engine::attack_chains::AttackChainKb::load_default()?;
kb.by_tech("Spring Framework");
kb.by_cve("CVE-2022-22965");
kb.by_category(Category::Cloud);
kb.by_attack_technique("T1190");
```

CLI: `deep-eye vulndb chains [--tech X] [--cve Y] [--category Z]`.

## Skills integration

Defensive skills embed chains through the existing `knowledge`/`context` fields,
e.g. `knowledge: [attack_chains:spring]`; readiness validation checks that the
attack-chain corpus exists.

## Ethics

Authorized testing only. No scanning of third-party systems. Entries intentionally
omit exploit mechanics beyond what public advisories already state.
