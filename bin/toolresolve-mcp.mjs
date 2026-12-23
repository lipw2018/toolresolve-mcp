#!/usr/bin/env node
/**
 * toolresolve-mcp
 * Zero-dependency Model Context Protocol (MCP) server over stdio.
 *
 * Companion browser toolkit & read-only JSON catalog:
 * - https://toolresolve.com/
 * - https://toolresolve.com/.well-known/openapi.json
 * - https://toolresolve.com/api/ai-models-pricing.json
 */

import dns from 'node:dns/promises';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const SERVER_INFO = {
  name: 'toolresolve-mcp',
  version: '1.0.0',
};

const SUPPORTED_PROTOCOLS = new Set([
  '2024-11-05',
  '2025-03-26',
  '2025-06-18',
]);

const PRICING_API_URL = 'https://toolresolve.com/api/ai-models-pricing.json';
const TOOLS_API_URL = 'https://toolresolve.com/api/tools.json';
const DOH_ENDPOINT = 'https://cloudflare-dns.com/dns-query';

// Built-in offline fallback table (USD per 1M tokens) when offline or air-gapped.
const FALLBACK_MODELS = [
  { id: 'gpt-4o', name: 'GPT-4o', provider: 'OpenAI', contextWindow: 128000, inputPer1M: 2.50, cachedInputPer1M: 1.25, outputPer1M: 10.00 },
  { id: 'gpt-4o-mini', name: 'GPT-4o mini', provider: 'OpenAI', contextWindow: 128000, inputPer1M: 0.15, cachedInputPer1M: 0.075, outputPer1M: 0.60 },
  { id: 'o3-mini', name: 'o3-mini', provider: 'OpenAI', contextWindow: 200000, inputPer1M: 1.10, cachedInputPer1M: 0.55, outputPer1M: 4.40 },
  { id: 'claude-sonnet-4', name: 'Claude Sonnet 4', provider: 'Anthropic', contextWindow: 200000, inputPer1M: 3.00, cachedInputPer1M: 0.30, outputPer1M: 15.00 },
  { id: 'claude-haiku-3.5', name: 'Claude 3.5 Haiku', provider: 'Anthropic', contextWindow: 200000, inputPer1M: 0.80, cachedInputPer1M: 0.08, outputPer1M: 4.00 },
  { id: 'gemini-2.5-pro', name: 'Gemini 2.5 Pro', provider: 'Google', contextWindow: 1000000, inputPer1M: 1.25, cachedInputPer1M: 0.31, outputPer1M: 10.00 },
  { id: 'gemini-2.5-flash', name: 'Gemini 2.5 Flash', provider: 'Google', contextWindow: 1000000, inputPer1M: 0.15, cachedInputPer1M: 0.0375, outputPer1M: 0.60 },
  { id: 'gemini-helium', name: 'Gemini Helium', provider: 'Google / OpenRouter', contextWindow: 1000000, inputPer1M: 0.50, cachedInputPer1M: 0.125, outputPer1M: 2.00 },
  { id: 'mistral-5-flash', name: 'Mistral 5 Flash', provider: 'Mistral', contextWindow: 256000, inputPer1M: 0.15, cachedInputPer1M: 0.04, outputPer1M: 0.60 },
  { id: 'mistral-5-nano', name: 'Mistral 5 Nano', provider: 'Mistral', contextWindow: 128000, inputPer1M: 0.05, cachedInputPer1M: 0.015, outputPer1M: 0.20 },
  { id: 'intellect-4', name: 'INTELLECT-4', provider: 'Prime Intellect', contextWindow: 131072, inputPer1M: 0.80, cachedInputPer1M: 0.20, outputPer1M: 3.20 },
  { id: 'deepseek-r1', name: 'DeepSeek R1', provider: 'DeepSeek', contextWindow: 128000, inputPer1M: 0.55, cachedInputPer1M: 0.14, outputPer1M: 2.19 },
];

let cachedPricingCatalog = null;
let cachedPricingFetchedAt = 0;

async function getPricingModels() {
  const now = Date.now();
  if (cachedPricingCatalog && now - cachedPricingFetchedAt < 3600_000) {
    return cachedPricingCatalog;
  }
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    const res = await fetch(PRICING_API_URL, {
      headers: { accept: 'application/json', 'user-agent': 'toolresolve-mcp/1.0.0' },
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (res.ok) {
      const json = await res.json();
      if (Array.isArray(json.models) && json.models.length > 0) {
        cachedPricingCatalog = json.models;
        cachedPricingFetchedAt = now;
        return cachedPricingCatalog;
      }
    }
  } catch {
    // Offline fallback
  }
  return FALLBACK_MODELS;
}

// ---------- Tool 1: SPF & DMARC 10-Lookup Auditor ----------
async function queryTxt(name, expectedPrefixRe = null) {
  let records = [];
  try {
    const chunks = await dns.resolveTxt(name);
    records = chunks.map((parts) => parts.join(''));
    if (records.length > 0 && (!expectedPrefixRe || records.some((r) => expectedPrefixRe.test(r)))) {
      return records;
    }
  } catch (err) {
    if (err && (err.code === 'ENODATA' || err.code === 'ENOTFOUND')) return [];
  }

  // TCP DNS fallback via dig +tcp for >512-byte TXT RRsets where c-ares UDP truncates records
  try {
    const { stdout } = await execFileAsync('dig', ['+tcp', '+time=2', '+tries=1', '+short', 'TXT', name], { timeout: 3500 });
    const tcpRecords = stdout
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean)
      .map((l) => l.replace(/^"|"$/g, '').replace(/"\s*"/g, ''));
    if (tcpRecords.length > 0) return tcpRecords;
  } catch {
    // dig not installed (e.g. Windows); fall back to UDP result or DoH
  }

  if (records.length > 0) return records;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);
  try {
    const url = `${DOH_ENDPOINT}?name=${encodeURIComponent(name)}&type=TXT`;
    const res = await fetch(url, { headers: { accept: 'application/dns-json' }, signal: controller.signal });
    if (!res.ok) throw new Error(`DoH HTTP ${res.status} for ${name}`);
    const data = await res.json();
    return (data.Answer || [])
      .filter((ans) => ans.type === 16 && typeof ans.data === 'string')
      .map((ans) => ans.data.replace(/^"|"$/g, '').replace(/"\s*"/g, ''));
  } finally {
    clearTimeout(timer);
  }
}

async function countSpfLookups(domain, visited = new Set(), depth = 0) {
  const lower = domain.toLowerCase();
  if (depth > 12 || visited.has(lower)) {
    return { lookups: 0, record: null, loop: visited.has(lower), tree: [] };
  }
  visited.add(lower);
  const txts = await queryTxt(domain, /^v=spf1(\s|$)/i);
  const spfRecords = txts.filter((t) => /^v=spf1(\s|$)/i.test(t));
  const spf = spfRecords[0] || null;
  if (!spf) {
    return { lookups: 0, record: null, multipleSpf: false, loop: false, tree: [] };
  }

  let lookups = 0;
  const tree = [];
  const tokens = spf.trim().split(/\s+/).slice(1);

  for (const raw of tokens) {
    const token = raw.replace(/^[+\-~?]/, '');
    if (/^include:(.+)$/i.test(token)) {
      const target = token.slice(token.indexOf(':') + 1);
      lookups += 1;
      const child = await countSpfLookups(target, new Set(visited), depth + 1);
      lookups += child.lookups;
      tree.push({ mechanism: raw, target, childLookups: child.lookups, loop: child.loop });
    } else if (/^redirect=(.+)$/i.test(token)) {
      const target = token.slice(token.indexOf('=') + 1);
      lookups += 1;
      const child = await countSpfLookups(target, new Set(visited), depth + 1);
      lookups += child.lookups;
      tree.push({ mechanism: raw, target, childLookups: child.lookups, loop: child.loop });
    } else if (/^(a|mx|ptr|exists)([:/].*)?$/i.test(token)) {
      lookups += 1;
      tree.push({ mechanism: raw, target: domain, childLookups: 0, loop: false });
    }
  }
  return {
    lookups,
    record: spf,
    multipleSpf: spfRecords.length > 1,
    loop: tree.some((n) => n.loop),
    tree,
  };
}

async function auditSpfDmarc({ domain, dkim_selector }) {
  const clean = String(domain || '').trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '').toLowerCase();
  if (!clean || !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(clean)) {
    throw new Error('Provide a valid hostname such as "example.com".');
  }
  const spf = await countSpfLookups(clean);
  const dmarcTxts = await queryTxt(`_dmarc.${clean}`);
  const dmarcRecord = dmarcTxts.find((t) => /^v=DMARC1\s*;/i.test(t)) || null;
  const pMatch = dmarcRecord ? dmarcRecord.match(/(?:^|;\s*)p=([a-z]+)/i) : null;
  const ruaMatch = dmarcRecord ? dmarcRecord.match(/(?:^|;\s*)rua=([^;]+)/i) : null;

  let dkimRecord = null;
  if (dkim_selector && /^[a-z0-9._-]+$/i.test(dkim_selector)) {
    const dkimTxts = await queryTxt(`${dkim_selector}._domainkey.${clean}`);
    dkimRecord = dkimTxts.find((t) => /v=DKIM1|p=/i.test(t)) || null;
  }

  const spfVerdict = !spf.record
    ? 'NO_SPF'
    : spf.multipleSpf
      ? 'PERMERROR_MULTIPLE_SPF_RECORDS'
      : spf.lookups > 10
        ? 'PERMERROR_EXCEEDS_10_LOOKUPS'
        : spf.lookups >= 8
          ? 'WARNING_NEAR_10_LOOKUP_LIMIT'
          : 'PASS';

  return {
    domain: clean,
    spf: {
      verdict: spfVerdict,
      dnsLookupsUsed: spf.lookups,
      rfc7208Limit: 10,
      record: spf.record,
      multipleRecordsDetected: spf.multipleSpf,
      mechanisms: spf.tree,
    },
    dmarc: {
      present: Boolean(dmarcRecord),
      policy: pMatch ? pMatch[1].toLowerCase() : 'missing',
      rua: ruaMatch ? ruaMatch[1].trim() : null,
      record: dmarcRecord,
    },
    ...(dkim_selector
      ? {
          dkim: {
            selector: dkim_selector,
            present: Boolean(dkimRecord),
            record: dkimRecord,
          },
        }
      : {}),
    interactiveReportUrl: `https://toolresolve.com/spf-dmarc-checker/?domain=${encodeURIComponent(clean)}`,
  };
}

// ---------- Tool 2: LLM Token & API Cost Estimator ----------
const CJK_RE = /[\u3000-\u303f\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uac00-\ud7af]/g;
const CODE_SYM_RE = /[{}[\]()<>:;,.=+\-*/%&|^~!@#$?\\"'`]/g;

function estimateBpeTokens(text) {
  if (!text) return 0;
  const chars = text.length;
  const cjkMatches = text.match(CJK_RE);
  const cjkCount = cjkMatches ? cjkMatches.length : 0;
  const nonCjk = cjkCount ? text.replace(CJK_RE, ' ') : text;
  const symMatches = nonCjk.match(CODE_SYM_RE);
  const symCount = symMatches ? symMatches.length : 0;
  const isCode = (chars > 0 && symCount / chars > 0.075) || /^\s*[{[]/.test(text);
  const asciiTokens = isCode ? nonCjk.length / 3.25 : nonCjk.length / 4.0;
  return Math.max(1, Math.round(asciiTokens + cjkCount * 1.15));
}

async function estimateLlmTokenCost(args = {}) {
  const models = await getPricingModels();
  const q = String(args.model || 'gpt-4o').toLowerCase().trim();
  const matched =
    models.find((m) => String(m.id).toLowerCase() === q) ||
    models.find((m) => Array.isArray(m.aliases) && m.aliases.some((a) => String(a).toLowerCase() === q)) ||
    models.find((m) => String(m.name).toLowerCase() === q) ||
    models.find((m) => String(m.id).toLowerCase().includes(q) || String(m.name).toLowerCase().includes(q)) ||
    FALLBACK_MODELS[0];

  const estimatedFromPrompt = args.prompt_text ? estimateBpeTokens(String(args.prompt_text)) : 0;
  const inputTokens = Math.max(0, Number(args.input_tokens ?? (estimatedFromPrompt || 1000)));
  const outputTokens = Math.max(0, Number(args.output_tokens ?? 500));
  const cacheHitPct = Math.max(0, Math.min(100, Number(args.cache_hit_percent ?? 0)));
  const requestsPerDay = Math.max(0, Number(args.requests_per_day ?? 100));

  const isPerRequestModel = matched.billingModel === 'per_request' && matched.perRequestUsd != null;
  const inRate = isPerRequestModel ? 0 : Number(args.custom_input_per_1m ?? matched.inputPer1M ?? 2.5);
  const cacheRate = isPerRequestModel ? 0 : Number(args.custom_cached_per_1m ?? matched.cachedInputPer1M ?? inRate * 0.25);
  const outRate = isPerRequestModel ? 0 : Number(args.custom_output_per_1m ?? matched.outputPer1M ?? 10.0);

  const cachedTok = inputTokens * (cacheHitPct / 100);
  const uncachedTok = inputTokens - cachedTok;
  const perRequestUsd = isPerRequestModel
    ? Number(matched.perRequestUsd)
    : (uncachedTok / 1e6) * inRate + (cachedTok / 1e6) * cacheRate + (outputTokens / 1e6) * outRate;
  const perRequestNoCacheUsd = isPerRequestModel
    ? Number(matched.perRequestUsd)
    : (inputTokens / 1e6) * inRate + (outputTokens / 1e6) * outRate;
  const monthlyUsd = perRequestUsd * requestsPerDay * 30;
  const monthlyNoCacheUsd = perRequestNoCacheUsd * requestsPerDay * 30;

  const deepLink = `https://toolresolve.com/llm-token-cost-calculator/?model=${encodeURIComponent(matched.id)}&input_tokens=${Math.round(inputTokens)}&output_tokens=${Math.round(outputTokens)}&cached_tokens=${Math.round(cachedTok)}&requests=${Math.round(requestsPerDay)}`;

  return {
    matchedModel: {
      id: matched.id,
      name: matched.name,
      provider: matched.provider,
      contextWindow: matched.contextWindow || null,
      ratesUsdPer1M: {
        input: inRate,
        cachedInput: cacheRate,
        output: outRate,
      },
    },
    workload: {
      inputTokens: Math.round(inputTokens),
      estimatedFromPromptText: estimatedFromPrompt || undefined,
      outputTokens: Math.round(outputTokens),
      cacheHitPercent: cacheHitPct,
      requestsPerDay,
    },
    costEstimateUsd: {
      perRequest: Number(perRequestUsd.toFixed(8)),
      per1kRequests: Number((perRequestUsd * 1000).toFixed(4)),
      daily: Number((perRequestUsd * requestsPerDay).toFixed(4)),
      monthly30d: Number(monthlyUsd.toFixed(2)),
      monthly30dWithoutCaching: Number(monthlyNoCacheUsd.toFixed(2)),
      monthlyPromptCacheSavings: Number(Math.max(0, monthlyNoCacheUsd - monthlyUsd).toFixed(2)),
    },
    interactiveCalculatorUrl: deepLink,
    pricingCatalogUrl: PRICING_API_URL,
  };
}

// ---------- Tool 3: Local Base64URL & JWT Expiry Codec ----------
function toBase64Url(buf, keepPadding = false) {
  const b64 = buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_');
  return keepPadding ? b64 : b64.replace(/=+$/, '');
}

function fromBase64Url(str) {
  const normalized = str.trim().replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  return Buffer.from(normalized + pad, 'base64');
}

function base64urlCodec({ input, mode = 'decode', keep_padding = false }) {
  const raw = String(input ?? '');
  const trimmed = raw.trim();
  const isJwtShape = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(trimmed);

  if (mode === 'encode') {
    const encoded = toBase64Url(Buffer.from(raw, 'utf8'), Boolean(keep_padding));
    return {
      mode: 'encode',
      inputBytes: Buffer.byteLength(raw, 'utf8'),
      output: encoded,
      shareableToolUrl: raw.length <= 200
        ? `https://toolresolve.com/base64url-decode/?input=${encodeURIComponent(raw)}&mode=encode`
        : 'https://toolresolve.com/base64url-decode/',
    };
  }

  if (mode === 'std_to_url') {
    const converted = trimmed.replace(/\+/g, '-').replace(/\//g, '_');
    const out = keep_padding ? converted : converted.replace(/=+$/, '');
    return {
      mode: 'std_to_url',
      output: out,
      toolUrl: 'https://toolresolve.com/base64url-decode/',
    };
  }

  // Decode mode (supports standalone Base64URL or 3-part JWT local inspection)
  if (isJwtShape) {
    const [hSeg, pSeg, sigSeg] = trimmed.split('.');
    let header = null;
    let payload = null;
    try { header = JSON.parse(fromBase64Url(hSeg).toString('utf8')); } catch {}
    try { payload = JSON.parse(fromBase64Url(pSeg).toString('utf8')); } catch {}
    const nowSec = Math.floor(Date.now() / 1000);
    const exp = payload && typeof payload.exp === 'number' ? payload.exp : null;
    return {
      mode: 'jwt_local_inspect',
      privacyNote: 'Inspected 100% locally in stdio MCP process; signed JWT is omitted from URLs.',
      header,
      payload,
      hasSignatureSegment: Boolean(sigSeg),
      expiration: exp
        ? {
            expUnix: exp,
            expIsoUtc: new Date(exp * 1000).toISOString(),
            isExpired: nowSec >= exp,
            secondsRemaining: exp - nowSec,
          }
        : null,
      browserInspectorUrl: 'https://toolresolve.com/jwt-expiration-checker/',
    };
  }

  const decodedBuf = fromBase64Url(trimmed);
  const utf8 = decodedBuf.toString('utf8');
  return {
    mode: 'decode',
    decodedUtf8: utf8,
    byteLength: decodedBuf.length,
    hexPreview: decodedBuf.subarray(0, 64).toString('hex'),
    shareableToolUrl: trimmed.length <= 200
      ? `https://toolresolve.com/base64url-decode/?input=${encodeURIComponent(trimmed)}&mode=decode`
      : 'https://toolresolve.com/base64url-decode/',
  };
}

// ---------- Tool 4: Monotonic RFC 9562 UUIDv7 Generator & Decoder ----------
let lastMs = 0;
let seqCounter = 0;

function makeUuidV7(nowMs = Date.now()) {
  if (nowMs === lastMs) {
    seqCounter = (seqCounter + 1) & 0x0fff;
    if (seqCounter === 0) nowMs += 1;
  } else {
    lastMs = nowMs;
    seqCounter = crypto.randomBytes(2).readUInt16BE(0) & 0x03ff;
  }
  const buf = crypto.randomBytes(16);
  const msBig = BigInt(nowMs);
  buf[0] = Number((msBig >> 40n) & 0xffn);
  buf[1] = Number((msBig >> 32n) & 0xffn);
  buf[2] = Number((msBig >> 24n) & 0xffn);
  buf[3] = Number((msBig >> 16n) & 0xffn);
  buf[4] = Number((msBig >> 8n) & 0xffn);
  buf[5] = Number(msBig & 0xffn);
  // Version 7 (0111) + 12-bit monotonic rand_a counter
  buf[6] = 0x70 | ((seqCounter >> 8) & 0x0f);
  buf[7] = seqCounter & 0xff;
  // Variant RFC 9562 (10xx)
  buf[8] = (buf[8] & 0x3f) | 0x80;

  const hex = buf.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function generateUuidV7({ count = 5, decode_uuid }) {
  if (decode_uuid) {
    const hex = String(decode_uuid).trim().replace(/-/g, '').toLowerCase();
    if (!/^[0-9a-f]{32}$/.test(hex)) {
      throw new Error('Invalid 128-bit UUID hex format.');
    }
    const version = parseInt(hex[12], 16);
    const ms = Number(BigInt(`0x${hex.slice(0, 12)}`));
    return {
      uuid: decode_uuid,
      version,
      embeddedTimestampMs: version === 7 ? ms : null,
      embeddedIsoUtc: version === 7 ? new Date(ms).toISOString() : null,
      toolUrl: 'https://toolresolve.com/uuid-v7-generator/',
    };
  }
  const n = Math.max(1, Math.min(50, Number(count) || 5));
  const uuids = Array.from({ length: n }, () => makeUuidV7());
  return {
    standard: 'RFC 9562 UUIDv7 (48-bit Unix ms + monotonic rand_a + CSPRNG)',
    count: n,
    uuids,
    toolUrl: 'https://toolresolve.com/uuid-v7-generator/',
  };
}

// ---------- Tool 5: Unix Epoch & Timezone Converter ----------
function convertUnixTimestamp({ value, timezone = 'UTC' }) {
  const raw = value != null && String(value).trim() !== '' ? String(value).trim() : String(Date.now());
  let ms;
  let detectedUnit;

  if (/^-?\d+(\.\d+)?$/.test(raw)) {
    const num = Number(raw);
    const abs = Math.abs(num);
    if (abs >= 1e16) {
      ms = Math.round(num / 1e6);
      detectedUnit = 'nanoseconds';
    } else if (abs >= 1e14) {
      ms = Math.round(num / 1e3);
      detectedUnit = 'microseconds';
    } else if (abs >= 1e11) {
      ms = Math.round(num);
      detectedUnit = 'milliseconds';
    } else {
      ms = Math.round(num * 1000);
      detectedUnit = 'seconds';
    }
  } else {
    const parsed = Date.parse(raw);
    if (Number.isNaN(parsed)) {
      throw new Error(`Unable to parse timestamp or ISO date: "${raw}"`);
    }
    ms = parsed;
    detectedUnit = 'iso_string';
  }

  const d = new Date(ms);
  let formattedTz;
  try {
    formattedTz = new Intl.DateTimeFormat('en-US', {
      timeZone: timezone,
      dateStyle: 'full',
      timeStyle: 'long',
    }).format(d);
  } catch {
    formattedTz = d.toUTCString();
  }

  const unixSeconds = Math.floor(ms / 1000);
  return {
    input: raw,
    detectedUnit,
    unixSeconds,
    unixMilliseconds: ms,
    iso8601Utc: d.toISOString(),
    timezone,
    formattedInTimezone: formattedTz,
    interactiveUrl: `https://toolresolve.com/timestamp/?ts=${unixSeconds}`,
  };
}

// ---------- MCP Tool Definitions ----------
const TOOLS = [
  {
    name: 'audit_spf_dmarc',
    description:
      'Recursively audit a domain SPF TXT record against the RFC 7208 10-DNS-lookup limit (detecting PermError >10 lookups, loops, or duplicate v=spf1 records) and inspect _dmarc policy.',
    annotations: { title: 'SPF & DMARC 10-Lookup Auditor', readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string', description: 'Domain name to inspect (e.g. "example.com").' },
        dkim_selector: { type: 'string', description: 'Optional DKIM selector to verify (e.g. "google" or "selector1").' },
      },
      required: ['domain'],
    },
  },
  {
    name: 'estimate_llm_token_cost',
    description:
      'Estimate LLM BPE token count and calculate per-request, daily, and 30-day API costs (including cached-input discounts) using ToolResolve live AI model pricing catalog.',
    annotations: { title: 'LLM Token & Prompt-Cache Cost Estimator', readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        model: { type: 'string', description: 'Model ID or name (e.g. "gpt-4o", "claude-sonnet-4", "gemini-2.5-flash", "gemini-helium", "mistral-5-flash", "deepseek-r1").' },
        prompt_text: { type: 'string', description: 'Optional sample prompt or JSON payload to estimate input tokens automatically.' },
        input_tokens: { type: 'number', description: 'Input tokens per request (if not derived from prompt_text).' },
        output_tokens: { type: 'number', description: 'Output tokens per request (default: 500).' },
        cache_hit_percent: { type: 'number', description: 'Prompt cache hit percentage 0-100 (default: 0).' },
        requests_per_day: { type: 'number', description: 'Daily API request volume for 30-day FinOps projection (default: 100).' },
      },
    },
  },
  {
    name: 'base64url_codec',
    description:
      'Encode or decode RFC 4648 Section 5 URL-safe Base64 (- and _ alphabet), convert standard Base64 to Base64URL, or locally inspect a 3-part JWT header/payload/exp without sending tokens over the network.',
    annotations: { title: 'RFC 4648 Base64URL & Local JWT Inspector', readOnlyHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        input: { type: 'string', description: 'Text, Base64URL string, standard Base64 string, or 3-part JWT.' },
        mode: { type: 'string', enum: ['decode', 'encode', 'std_to_url'], description: 'Operation mode (default: "decode").' },
        keep_padding: { type: 'boolean', description: 'Preserve trailing "=" padding when encoding (default: false).' },
      },
      required: ['input'],
    },
  },
  {
    name: 'generate_uuid_v7',
    description:
      'Generate time-ordered monotonic RFC 9562 UUIDv7 database primary keys (48-bit Unix ms + CSPRNG) or extract the embedded UTC timestamp from an existing UUIDv7.',
    annotations: { title: 'RFC 9562 UUIDv7 Generator & Timestamp Decoder', readOnlyHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        count: { type: 'integer', minimum: 1, maximum: 50, description: 'Number of monotonic UUIDv7 IDs to generate (1-50, default: 5).' },
        decode_uuid: { type: 'string', description: 'Optional existing UUIDv7 string to decode its 48-bit embedded UTC timestamp.' },
      },
    },
  },
  {
    name: 'convert_unix_timestamp',
    description:
      'Convert Unix epoch timestamps (auto-detecting seconds, milliseconds, microseconds, nanoseconds) or ISO-8601 dates into UTC and any IANA timezone.',
    annotations: { title: 'Unix Epoch & IANA Timezone Converter', readOnlyHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        value: { type: 'string', description: 'Unix timestamp or ISO-8601 string (omit for current time).' },
        timezone: { type: 'string', description: 'IANA timezone such as "UTC", "America/New_York", "Europe/London", or "Asia/Shanghai".' },
      },
    },
  },
];

const RESOURCES = [
  {
    uri: 'toolresolve://pricing/ai-models',
    name: 'AI Models Token Pricing Catalog (JSON)',
    description: 'Verified LLM API token rates (input, cached input, output per 1M tokens) and context windows from toolresolve.com.',
    mimeType: 'application/json',
  },
  {
    uri: 'toolresolve://catalog/tools',
    name: 'ToolResolve Browser Developer Tools & Deep-Link Schema',
    description: 'Catalog of client-side developer utilities and deep-link query parameters on toolresolve.com.',
    mimeType: 'application/json',
  },
];

// ---------- JSON-RPC 2.0 Dispatcher ----------
async function handleRequest(msg) {
  if (!msg || typeof msg !== 'object') return null;
  const { id, method, params } = msg;

  // Notifications carry no `id`
  if (id === undefined) return null;

  try {
    if (method === 'initialize') {
      const requested = params?.protocolVersion;
      const protocolVersion = SUPPORTED_PROTOCOLS.has(requested) ? requested : '2024-11-05';
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion,
          capabilities: {
            tools: { listChanged: false },
            resources: { subscribe: false, listChanged: false },
            prompts: { listChanged: false },
          },
          serverInfo: SERVER_INFO,
        },
      };
    }

    if (method === 'ping') {
      return { jsonrpc: '2.0', id, result: {} };
    }

    if (method === 'tools/list') {
      return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
    }

    if (method === 'prompts/list') {
      return { jsonrpc: '2.0', id, result: { prompts: [] } };
    }

    if (method === 'resources/list') {
      return { jsonrpc: '2.0', id, result: { resources: RESOURCES } };
    }

    if (method === 'resources/read') {
      const uri = params?.uri;
      if (uri === 'toolresolve://pricing/ai-models') {
        const models = await getPricingModels();
        return {
          jsonrpc: '2.0',
          id,
          result: {
            contents: [
              {
                uri,
                mimeType: 'application/json',
                text: JSON.stringify({ source: PRICING_API_URL, models }, null, 2),
              },
            ],
          },
        };
      }
      if (uri === 'toolresolve://catalog/tools') {
        let catalog = { source: TOOLS_API_URL, homepage: 'https://toolresolve.com/' };
        try {
          const res = await fetch(TOOLS_API_URL, { headers: { accept: 'application/json' } });
          if (res.ok) catalog = await res.json();
        } catch {}
        return {
          jsonrpc: '2.0',
          id,
          result: {
            contents: [{ uri, mimeType: 'application/json', text: JSON.stringify(catalog, null, 2) }],
          },
        };
      }
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: `Unknown resource URI: ${uri}` },
      };
    }

    if (method === 'tools/call') {
      const toolName = params?.name;
      const toolArgs = params?.arguments || {};
      let payload;
      if (toolName === 'audit_spf_dmarc') payload = await auditSpfDmarc(toolArgs);
      else if (toolName === 'estimate_llm_token_cost') payload = await estimateLlmTokenCost(toolArgs);
      else if (toolName === 'base64url_codec') payload = base64urlCodec(toolArgs);
      else if (toolName === 'generate_uuid_v7') payload = generateUuidV7(toolArgs);
      else if (toolName === 'convert_unix_timestamp') payload = convertUnixTimestamp(toolArgs);
      else {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32602, message: `Unknown tool: ${toolName}` },
        };
      }
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
          isError: false,
        },
      };
    }

    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    };
  } catch (err) {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        content: [{ type: 'text', text: `Error: ${err?.message || String(err)}` }],
        isError: true,
      },
    };
  }
}

// ---------- Dual-Mode Stdio Framing (MCP Newline JSON + Content-Length fallback) ----------
if (process.argv.includes('--help') || process.argv.includes('-h')) {
  process.stdout.write(
    'toolresolve-mcp v1.0.0 — Zero-dependency MCP server over stdio.\n' +
      'Docs & web utilities: https://toolresolve.com/\n'
  );
  process.exit(0);
}

let rawBuf = Buffer.alloc(0);
let useContentLength = false;

function writeResponse(obj, framed) {
  if (!obj) return;
  const json = JSON.stringify(obj);
  if (framed) {
    const byteLen = Buffer.byteLength(json, 'utf8');
    process.stdout.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
  } else {
    process.stdout.write(`${json}\n`);
  }
}

process.stdin.on('data', async (chunk) => {
  rawBuf = Buffer.concat([rawBuf, chunk]);

  while (rawBuf.length > 0) {
    const preview = rawBuf.subarray(0, 32).toString('utf8');
    if (preview.startsWith('Content-Length:')) {
      useContentLength = true;
      const headerEnd = rawBuf.indexOf('\r\n\r\n');
      if (headerEnd === -1) break;
      const headerText = rawBuf.subarray(0, headerEnd).toString('utf8');
      const m = headerText.match(/Content-Length:\s*(\d+)/i);
      if (!m) {
        rawBuf = rawBuf.subarray(headerEnd + 4);
        continue;
      }
      const len = parseInt(m[1], 10);
      const bodyStart = headerEnd + 4;
      if (rawBuf.length < bodyStart + len) break;
      const body = rawBuf.subarray(bodyStart, bodyStart + len).toString('utf8');
      rawBuf = rawBuf.subarray(bodyStart + len);
      try {
        const res = await handleRequest(JSON.parse(body));
        writeResponse(res, true);
      } catch {}
    } else {
      const nl = rawBuf.indexOf(0x0a); // '\n'
      if (nl === -1) break;
      const line = rawBuf.subarray(0, nl).toString('utf8').trim();
      rawBuf = rawBuf.subarray(nl + 1);
      if (!line) continue;
      try {
        const res = await handleRequest(JSON.parse(line));
        writeResponse(res, useContentLength);
      } catch {}
    }
  }
});
