# toolresolve-mcp

**Zero-dependency Model Context Protocol (MCP) server** for privacy-first developer utilities — runs instantly on Node.js 18+ with **zero `npm install` bloat** for local crypto/encoding tasks, DNS email-security audits, and LLM FinOps token cost estimation.

Companion browser toolkit & machine-readable OpenAPI catalog: **[toolresolve.com](https://toolresolve.com/)**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js >= 18](https://img.shields.io/badge/node-%3E%3D18.0.0-brightgreen.svg)](https://nodejs.org/)
[![OpenAPI 3.1](https://img.shields.io/badge/OpenAPI-3.1-6BA539.svg)](https://toolresolve.com/.well-known/openapi.json)

---

## Included MCP Tools

| Tool Name | Description | Interactive Browser Companion |
| --- | --- | --- |
| `audit_spf_dmarc` | Recursively counts a domain's **RFC 7208 SPF 10-DNS-lookup limit** (`include`, `redirect`, `a`, `mx`, `ptr`, `exists`), detects loops or duplicate `v=spf1` records, and inspects `_dmarc` policy + optional DKIM selector. | [SPF & DMARC Checker](https://toolresolve.com/spf-dmarc-checker/) |
| `estimate_llm_token_cost` | Estimates BPE input tokens from text/JSON and projects per-request, per-1K, daily, and 30-day API costs (including **prompt-cache hit discounts**) using [ToolResolve's live JSON pricing catalog](https://toolresolve.com/api/ai-models-pricing.json) with an offline fallback table. | [LLM Token Cost Calculator](https://toolresolve.com/llm-token-cost-calculator/) |
| `base64url_codec` | Encodes/decodes **RFC 4648 §5 URL-safe Base64** (`-` and `_`), converts standard Base64 to Base64URL, or inspects 3-part **JWT** `header`/`payload`/`exp` **100% locally** inside the stdio process without transmitting secrets. | [Base64URL Encoder & Decoder](https://toolresolve.com/base64url-decode/) |
| `generate_uuid_v7` | Generates 1–50 time-ordered monotonic **RFC 9562 UUIDv7** database keys (48-bit Unix ms + monotonic counter + CSPRNG) or extracts the embedded UTC timestamp from an existing UUIDv7. | [UUID v7 Generator](https://toolresolve.com/uuid-v7-generator/) |
| `convert_unix_timestamp` | Auto-detects Unix seconds, milliseconds, microseconds, nanoseconds, or ISO-8601 strings and formats into UTC + any IANA timezone. | [Unix Timestamp Converter](https://toolresolve.com/timestamp/) |

Also exposes two MCP Resources:
- `toolresolve://pricing/ai-models` → Live AI model pricing & context window JSON (`https://toolresolve.com/api/ai-models-pricing.json`)
- `toolresolve://catalog/tools` → ToolResolve developer tool catalog & deep-link query schemas (`https://toolresolve.com/api/tools.json`)

---

## Quick Start (Claude Desktop / Cursor / Windsurf / Antigravity)

Because `toolresolve-mcp` uses **only built-in Node.js modules** (`node:dns/promises`, `node:crypto`), you can run it directly via `npx` from GitHub or clone it locally:

### Option 1: Zero-Install via `npx`

Add to your `claude_desktop_config.json`, `.cursor/mcp.json`, or MCP settings:

```json
{
  "mcpServers": {
    "toolresolve": {
      "command": "npx",
      "args": ["-y", "github:lipw2018/toolresolve-mcp"]
    }
  }
}
```

### Option 2: Local Clone (Air-Gapped / Instant Startup)

```bash
git clone https://github.com/lipw2018/toolresolve-mcp.git
node toolresolve-mcp/bin/toolresolve-mcp.mjs --help
```

```json
{
  "mcpServers": {
    "toolresolve": {
      "command": "node",
      "args": ["/absolute/path/to/toolresolve-mcp/bin/toolresolve-mcp.mjs"]
    }
  }
}
```

---

## Example Prompts for Your AI Coding Agent

- *"Audit `cloudflare.com` with `audit_spf_dmarc` and check how close their SPF record is to the 10-DNS-lookup PermError ceiling."*
- *"Use `estimate_llm_token_cost` to compare 5,000 requests/day on `claude-sonnet-4` vs `gemini-2.5-flash` with 24,000 input tokens (70% cached) and 1,200 output tokens, and give me the pre-filled calculator link."*
- *"Generate 10 monotonic `UUIDv7` rows for my PostgreSQL migration fixture."*
- *"Decode `Pj4-Pz8_` using `base64url_codec` and explain why standard Base64 breaks OAuth URL query strings."*

---

## Public Read-Only JSON Endpoints

If you are building an HTTP agent, OpenAPI action, or custom RAG workflow without stdio MCP, you can query ToolResolve's zero-auth static JSON endpoints directly (`CORS: *`):

- **OpenAPI 3.1 Spec**: `https://toolresolve.com/.well-known/openapi.json`
- **AI Model Pricing JSON**: `https://toolresolve.com/api/ai-models-pricing.json`
- **Developer Tools & Deep-Link Schema**: `https://toolresolve.com/api/tools.json`
- **LLM Discovery Index**: `https://toolresolve.com/llms.txt`

---

## License

MIT © [ToolResolve](https://toolresolve.com/)
