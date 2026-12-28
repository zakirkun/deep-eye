# Orvex provider (OpenAI-compatible)

Public docs verified from https://orvex.id/ and https://orvex.id/docs:

- Orvex exposes an **OpenAI-compatible** surface at `https://api.orvex.id/v1`.
- Chat endpoint: `POST /v1/chat/completions` (streaming and tools supported).
- Auth header: `Authorization: Bearer ovx_live_...` (Bearer API key).
- Error JSON shape: `{"error":{"code","type","message","request_id"}}`.
- Every response carries `x-request-id`.
- Example model IDs include `orvexa/smart-chat`, `orvexa/gpt-4o-mini`; list live models with `GET /v1/models` using your key.

## Configuration

Rust config (`config/config.yaml`):

```yaml
ai_providers:
  orvex:
    enabled: true
    base_url: "https://api.orvex.id/v1"   # https://orvex.id/ is normalized to this API base
    api_key_env: "ORVEX_API_KEY"          # preferred: read from environment
    model: "orvexa/smart-chat"
    temperature: 0.2
    max_tokens: 2000
    timeout_secs: 60
    max_retries: 2
```

Set the key in the environment, never in the YAML file:

```bash
export ORVEX_API_KEY="ovx_live_<your-key>"
```

Do not commit `config/config.yaml` or any real key. The Rust config loader
expands `${ORVEX_API_KEY}` for legacy-style YAML and rejects placeholder/empty
keys on validation. Errors and provider responses are passed through the secret
redactor before logging or reporting.

## Behaviour

- Orvex setup and HTTP provider require `https://api.orvex.id/v1`. HTTP redirects are disabled. Existing custom Orvex endpoints must be migrated.
- Run `deep-eye` in a terminal to create missing settings and enter the local settings prompt (`/help`, `/status`, `/model`, `/exit`). No chat or tool execution here. For CI use `deep-eye onboard --non-interactive`. Setup references `ORVEX_API_KEY` and never asks for or writes its value.
- Retries use exponential backoff on network errors, HTTP 429, and 5xx; non-retryable
  4xx errors fail fast with structured fields (`status`, `code`, `type`, `request_id`).
- Failover: list other enabled provider names in `failover`, or other enabled
  providers are tried in deterministic order after the primary.
- Other providers remain supported via OpenAI-compatible `base_url` and Ollama.
