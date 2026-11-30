// Tests for mcp/server.mjs. Run: node --test tests/mcp/
// Platform parts skip (with a message) when that OS's pc-guardian scripts are not present yet.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const SERVER = join(ROOT, 'mcp', 'server.mjs');
const PLATFORM = process.platform === 'win32' ? 'windows' : process.platform === 'darwin' ? 'macos' : 'linux';
const EXT = PLATFORM === 'windows' ? 'ps1' : 'sh';
const script = (name) => join(ROOT, 'skills', 'pc-guardian', 'scripts', PLATFORM, `${name}.${EXT}`);
const missing = (name) => (existsSync(script(name)) ? false : `${script(name)} not present yet`);

function startServer() {
  const child = spawn(process.execPath, [SERVER], { stdio: ['pipe', 'pipe', 'pipe'] });
  const pending = new Map();
  const stdoutLines = [];
  let nextId = 1;
  child.stderr.resume();
  createInterface({ input: child.stdout }).on('line', (line) => {
    stdoutLines.push(line);
    const msg = JSON.parse(line); // every stdout line must be valid JSON-RPC
    const p = pending.get(msg.id);
    if (p) { pending.delete(msg.id); p(msg); }
  });
  const request = (method, params) => new Promise((res) => {
    const id = nextId++;
    pending.set(id, res);
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, ...(params ? { params } : {}) })}\n`);
  });
  const notify = (method, params) => child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method, ...(params ? { params } : {}) })}\n`);
  const call = async (name, args) => {
    const r = await request('tools/call', { name, arguments: args });
    assert.ok(r.result, `tools/call ${name} returned a JSON-RPC error: ${JSON.stringify(r.error)}`);
    return r.result;
  };
  const close = () => new Promise((res) => { child.once('exit', res); child.stdin.end(); });
  return { request, notify, call, close, stdoutLines };
}

async function initialized(version = '2025-11-25') {
  const s = startServer();
  const r = await s.request('initialize', { protocolVersion: version, capabilities: {}, clientInfo: { name: 'test', version: '0' } });
  s.notify('notifications/initialized');
  return { s, r };
}

test('initialize echoes a supported protocol version', async () => {
  for (const v of ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05']) {
    const { s, r } = await initialized(v);
    assert.equal(r.result.protocolVersion, v);
    assert.deepEqual(r.result.capabilities, { tools: { listChanged: false } });
    assert.equal(r.result.serverInfo.name, 'pc-guardian');
    assert.equal(r.result.serverInfo.version, '1.0.0');
    assert.match(r.result.instructions, /untrusted/i);
    assert.deepEqual((await s.request('ping')).result, {});
    await s.close();
  }
});

test('initialize with an unsupported version answers with the latest supported one', async () => {
  const { s, r } = await initialized('1999-01-01');
  assert.equal(r.result.protocolVersion, '2025-11-25');
  await s.close();
});

test('modern (2026-07-28) server/discover and per-request version', async () => {
  const s = startServer();
  const meta = (v) => ({ _meta: { 'io.modelcontextprotocol/protocolVersion': v, 'io.modelcontextprotocol/clientInfo': { name: 'test', version: '0' }, 'io.modelcontextprotocol/clientCapabilities': {} } });
  const d = await s.request('server/discover', meta('2026-07-28'));
  assert.equal(d.result.resultType, 'complete');
  assert.ok(d.result.supportedVersions.includes('2026-07-28'));
  assert.ok(d.result.supportedVersions.includes('2025-11-25'));
  assert.equal(d.result._meta['io.modelcontextprotocol/serverInfo'].name, 'pc-guardian');
  const bad = await s.request('server/discover', meta('1900-01-01'));
  assert.equal(bad.error.code, -32022);
  assert.equal(bad.error.data.requested, '1900-01-01');
  const list = await s.request('tools/list', meta('2026-07-28'));
  assert.equal(list.result.resultType, 'complete');
  assert.ok(list.result.tools.length > 0);
  await s.close();
});

test('tools/list: every tool has a description, inputSchema and honest annotations', async () => {
  const { s } = await initialized();
  const r = await s.request('tools/list');
  const tools = r.result.tools;
  assert.deepEqual(tools.map((t) => t.name).sort(), ['check_path', 'deep_scan', 'list_actions', 'remediate', 'reputation', 'scan', 'undo']);
  for (const t of tools) {
    assert.ok(t.description.length > 40, `${t.name} description`);
    assert.equal(t.inputSchema.type, 'object', `${t.name} inputSchema`);
    for (const h of ['readOnlyHint', 'destructiveHint', 'idempotentHint', 'openWorldHint']) assert.equal(typeof t.annotations[h], 'boolean', `${t.name} ${h}`);
  }
  const byName = Object.fromEntries(tools.map((t) => [t.name, t]));
  assert.equal(byName.scan.annotations.readOnlyHint, true);
  assert.equal(byName.remediate.annotations.destructiveHint, true);
  assert.ok(!('confirmed' in byName.remediate.inputSchema.properties), 'no client-side confirmed flag');
  await s.close();
});

test('JSON-RPC errors: unknown method, invalid params, invalid arguments', async () => {
  const { s } = await initialized();
  assert.equal((await s.request('no/such/method')).error.code, -32601);
  assert.equal((await s.request('tools/call', {})).error.code, -32602);
  assert.equal((await s.request('tools/call', { name: 'nope', arguments: {} })).error.code, -32602);
  assert.equal((await s.request('tools/call', { name: 'scan', arguments: 'x' })).error.code, -32602);
  // Argument validation failures are tool execution errors the model can correct.
  const badAction = await s.call('remediate', { action: 'format_disk', params: {} });
  assert.equal(badAction.isError, true);
  const confirmedFlag = await s.call('remediate', { action: 'quarantine', params: { path: 'x' }, confirmed: true });
  assert.equal(confirmedFlag.isError, true);
  const optionLike = await s.call('remediate', { action: 'quarantine', params: { path: '-Confirmed' } });
  assert.equal(optionLike.isError, true);
  assert.equal((await s.call('reputation', { sha256: ['abc'] })).isError, true);
  assert.equal((await s.call('undo', { id: '../../etc' })).isError, true);
  await s.close();
});

test('scan (hardening only) returns a JSON report', { skip: missing('scan'), timeout: 10 * 60 * 1000 }, async () => {
  const { s } = await initialized();
  const r = await s.call('scan', { checks: ['hardening'] });
  assert.equal(r.isError, false, JSON.stringify(r.content));
  assert.match(r.content[0].text, /untrusted/i);
  assert.deepEqual(JSON.parse(r.content[1].text), r.structuredContent);
  assert.equal(r.structuredContent.meta.platform, PLATFORM);
  assert.ok(r.structuredContent.summary && Array.isArray(r.structuredContent.findings));
  await s.close();
});

test('consent token flow: quarantine and undo a temp file', { skip: missing('remediate'), timeout: 5 * 60 * 1000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pcg-mcp-test-'));
  const file = join(dir, 'pcg-test-file.txt');
  writeFileSync(file, 'pc-guardian mcp test\n');
  const { s } = await initialized();
  try {
    // 1. No token: dry run, nothing changes, token issued.
    const dry = await s.call('remediate', { action: 'quarantine', params: { path: file } });
    assert.equal(dry.structuredContent.status, 'dry-run', JSON.stringify(dry.structuredContent));
    const tok = dry.structuredContent.confirm_token;
    assert.equal(typeof tok, 'string');
    assert.ok(existsSync(file), 'dry run must not move the file');

    // 2. Same token, different params: rejected, token not consumed.
    const tampered = await s.call('remediate', { action: 'quarantine', params: { path: `${file}.other` }, confirm_token: tok });
    assert.equal(tampered.isError, true);
    assert.match(tampered.content[0].text, /different request/);
    const wrongTool = await s.call('undo', { id: '20261128-101500-ab12', confirm_token: tok });
    assert.equal(wrongTool.isError, true);
    assert.ok(existsSync(file));

    // 3. Correct token: done, file quarantined.
    const done = await s.call('remediate', { action: 'quarantine', params: { path: file }, confirm_token: tok });
    assert.equal(done.structuredContent.status, 'done', JSON.stringify(done.structuredContent));
    assert.ok(!existsSync(file), 'file should be quarantined');
    const id = done.structuredContent.data.id;
    assert.match(id, /^\d{8}-\d{6}-\w+$/);

    // 4. Reuse: rejected.
    const reuse = await s.call('remediate', { action: 'quarantine', params: { path: file }, confirm_token: tok });
    assert.equal(reuse.isError, true);
    assert.match(reuse.content[0].text, /already used/);

    // 5. Undo: dry run, then confirm.
    const undoDry = await s.call('undo', { id });
    assert.equal(undoDry.structuredContent.status, 'dry-run', JSON.stringify(undoDry.structuredContent));
    assert.ok(!existsSync(file));
    const undone = await s.call('undo', { id, confirm_token: undoDry.structuredContent.confirm_token });
    assert.equal(undone.structuredContent.status, 'done', JSON.stringify(undone.structuredContent));
    assert.ok(existsSync(file), 'file should be restored');

    const list = await s.call('list_actions', {});
    assert.equal(list.structuredContent.status, 'ok');
  } finally {
    await s.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('stdout carries only JSON-RPC messages', async () => {
  const { s } = await initialized();
  await s.request('tools/list');
  await s.close();
  for (const line of s.stdoutLines) assert.equal(JSON.parse(line).jsonrpc, '2.0');
});
