# Provider Configuration — VigilTrace-AI

One unified namespace (Stage 6). Precedence: `AOBH_LLM_*` → `FREELLMAPI_*` → `ZAI_API_KEY`. Keys live in `.env` (git-ignored) or the environment — never hardcoded.

| variable | meaning |
|---|---|
| `AOBH_LLM_PROVIDER_ORDER` | comma list: `openai,zai` (default), `cmd:<template>` allowed |
| `AOBH_LLM_BASE_URL` | OpenAI-compatible base; falls back to `FREELLMAPI_BASE_URL` |
| `AOBH_LLM_API_KEY` | key; falls back to `FREELLMAPI_API_KEY`, then `ZAI_API_KEY` |
| `AOBH_LLM_MODEL` | model; falls back to `FREELLMAPI_DEFAULT_MODEL`, then `glm-4.6` |
| `AOBH_LLM_MIN_INTERVAL_S` / `AOBH_AGENT_MAX_TURNS` / `AOBH_AGENT_RETRY_SLEEP` | pacing/retry tuning |
| `ZAI_API_KEY` | drives opencode's zai provider AND the openai transport fallback |

OpenCode layer (`opencode.json`) is independent: `freellmapi/auto-smart` (default) + `zai/glm-4.6` selectable; per-agent `model:` pins.

## Failover

`ProviderManager` walks the priority chain: 429 → exponential cooldown (5s → 300s), quota/auth → 600s, 5xx/network → backoff; the NEXT eligible provider answers with the same conversation context (no reset, no repeated work). All-exhausted → one honest `TransportError` per turn; the daemon books a failed cycle and the queue continues. `provider.health()` reports per-provider requests/failures/rate-limits/tokens — never keys.

Free-tier reality: free catalogs rotate; FreeLLMAPI is explicitly NOT a production SLA. Use `zai/glm-4.6` for determinism.

## Windows PowerShell

```powershell
$env:AOBH_LLM_BASE_URL = "http://127.0.0.1:3001/v1"; $env:AOBH_LLM_API_KEY = "freellmapi-…"
[Environment]::SetEnvironmentVariable("AOBH_LLM_API_KEY", "freellmapi-…", "User")
```
