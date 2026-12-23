import { spawn } from 'node:child_process';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const bin = join(root, 'bin', 'toolresolve-mcp.mjs');

const proc = spawn(process.execPath, [bin], { stdio: ['pipe', 'pipe', 'inherit'] });

const responses = new Map();
let buf = '';
proc.stdout.setEncoding('utf8');
proc.stdout.on('data', (chunk) => {
  buf += chunk;
  let idx;
  while ((idx = buf.indexOf('\n')) !== -1) {
    const line = buf.slice(0, idx).trim();
    buf = buf.slice(idx + 1);
    if (!line) continue;
    const msg = JSON.parse(line);
    if (msg.id !== undefined) responses.set(msg.id, msg);
  }
});

function send(msg) {
  proc.stdin.write(JSON.stringify(msg) + '\n');
}

async function waitFor(id, timeoutMs = 6000) {
  const start = Date.now();
  while (!responses.has(id)) {
    if (Date.now() - start > timeoutMs) throw new Error(`Timeout waiting for id=${id}`);
    await new Promise((r) => setTimeout(r, 25));
  }
  return responses.get(id);
}

send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'smoke', version: '1.0' } } });
const initRes = await waitFor(1);
assert.equal(initRes.result.serverInfo.name, 'toolresolve-mcp');

send({ jsonrpc: '2.0', method: 'notifications/initialized' });
send({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
const listRes = await waitFor(2);
assert.equal(listRes.result.tools.length, 5);

send({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'base64url_codec', arguments: { input: 'Pj4-Pz8_', mode: 'decode' } } });
const b64Res = await waitFor(3);
const b64Json = JSON.parse(b64Res.result.content[0].text);
assert.equal(b64Json.decodedUtf8, '>>>???');

send({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'generate_uuid_v7', arguments: { count: 3 } } });
const uuidRes = await waitFor(4);
const uuidJson = JSON.parse(uuidRes.result.content[0].text);
assert.equal(uuidJson.uuids.length, 3);
assert.match(uuidJson.uuids[0], /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);

send({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'estimate_llm_token_cost', arguments: { model: 'gemini-2.5-flash', input_tokens: 10000, output_tokens: 1000, cache_hit_percent: 50, requests_per_day: 200 } } });
const costRes = await waitFor(5);
const costJson = JSON.parse(costRes.result.content[0].text);
assert.ok(costJson.costEstimateUsd.monthly30d > 0);

send({ jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'convert_unix_timestamp', arguments: { value: '1735689600', timezone: 'UTC' } } });
const tsRes = await waitFor(6);
const tsJson = JSON.parse(tsRes.result.content[0].text);
assert.equal(tsJson.iso8601Utc, '2025-01-01T00:00:00.000Z');

send({ jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'audit_spf_dmarc', arguments: { domain: 'cloudflare.com' } } });
const spfRes = await waitFor(7);
const spfJson = JSON.parse(spfRes.result.content[0].text);
assert.equal(spfJson.domain, 'cloudflare.com');
assert.ok(typeof spfJson.spf.dnsLookupsUsed === 'number');

proc.kill();
console.log('ALL 7 MCP JSON-RPC SMOKE TESTS PASSED:', {
  tools: listRes.result.tools.map((t) => t.name),
  decoded: b64Json.decodedUtf8,
  sampleUuidV7: uuidJson.uuids[0],
  monthlyCostUsd: costJson.costEstimateUsd.monthly30d,
  cloudflareSpfLookups: spfJson.spf.dnsLookupsUsed,
});
