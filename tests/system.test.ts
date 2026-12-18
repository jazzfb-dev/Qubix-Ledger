import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Server } from 'node:http';
import { startDevnet, DEMO } from '../src/devnet/devnet.ts';
import { getNetworks } from '../src/core/networks.ts';
import { scanAddress } from '../src/core/scanner.ts';
import { assess } from '../src/core/readiness.ts';
import { startApi, createApi } from '../src/api/server.ts';

let dev: Server, api: Server, apiUrl = '', devPort = '';

before(async () => {
  const d = await startDevnet(0);
  dev = d.server; devPort = new URL(d.url).port;
  process.env.QUBIX_DEVNET_PORT = devPort;
  const a = await startApi({ port: 0, defaultSet: 'devnet', allowedSets: ['devnet'], rateLimitPerMinute: 1000 });
  api = a.server; apiUrl = a.url;
});
after(() => { dev?.close(); api?.close(); });

test('readiness grades for every demo scenario', async () => {
  const expected: Record<string, [string, string]> = {
    atRisk: ['F', 'none'], registered: ['D', 'verified'], migrated: ['A', 'verified'], safe: ['R', 'none'],
    hidden: ['C', 'none'], forged: ['F', 'invalid'], delegated: ['F', 'none'],
  };
  const nets = getNetworks('devnet');
  for (const [k, addr] of Object.entries(DEMO)) {
    const r = assess(addr, await scanAddress(addr, nets));
    assert.deepEqual([r.grade, r.pqRegistration], expected[k], k);
    assert.equal(r.networksScanned, 8);
  }
});

test('key revealed on one chain puts balances on other chains at risk', async () => {
  const r = assess(DEMO.atRisk, await scanAddress(DEMO.atRisk, getNetworks('devnet')));
  assert.deepEqual(r.revealedOn, ['dev-ethereum']);
  assert.deepEqual(r.ecdsaControlledFunds.map(f => f.network).sort(), ['dev-ethereum', 'dev-polygon']);
});

test('unreachable networks are reported, not fatal', async () => {
  const nets = getNetworks('devnet').map((n, i) => i < 3 ? { ...n, rpc: 'http://127.0.0.1:1/rpc' } : n);
  const scans = await scanAddress(DEMO.atRisk, nets, { timeoutMs: 2000 });
  const r = assess(DEMO.atRisk, scans);
  assert.equal(r.networksFailed.length, 3);
  assert.equal(r.networksScanned, 5);
  const none = assess(DEMO.atRisk, scans.map(s => ({ ...s, ok: false })));
  assert.equal(none.grade, '?');
});

test('chainId mismatch is detected (wrong RPC for a network)', async () => {
  const nets = getNetworks('devnet');
  const swapped = [{ ...nets[0], rpc: nets[1].rpc }];
  const [s] = await scanAddress(DEMO.atRisk, swapped);
  assert.equal(s.ok, false);
  assert.match(s.error!, /chainId/);
});

const get = (p: string, init?: RequestInit) => fetch(apiUrl + p, init);

test('API: readiness, validation and errors', async () => {
  const ok = await (await get(`/api/readiness/${DEMO.migrated}`)).json();
  assert.equal(ok.readiness.grade, 'A');
  assert.equal((await get('/api/readiness/0x123')).status, 400);
  assert.equal((await get('/api/readiness/0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD')).status, 400, 'bad checksum');
  assert.equal((await get(`/api/readiness/${DEMO.migrated}?set=mainnet`)).status, 400, 'set not allowed');
  assert.equal((await get('/api/nope')).status, 404);
  assert.equal((await get('/../package.json')).status, 404);
});

test('API: binding verify endpoint rejects junk safely', async () => {
  const post = (body: string, type = 'application/json') => get('/api/bindings/verify', { method: 'POST', headers: { 'content-type': type }, body });
  assert.equal((await post('{}', 'text/plain')).status, 415);
  assert.equal((await post('{bad')).status, 400);
  assert.equal((await post('{}')).status, 400);
  assert.equal((await post('x'.repeat(70_000))).status, 413);
  const r = await post(JSON.stringify({ owner: 1, chainId: {}, registry: [], algorithm: 'x', nonce: null, publicKey: 5, proof: true, keyHash: 7 }));
  assert.equal(r.status, 200);
  assert.equal((await r.json()).valid, false);
});

test('API: dashboard served with strict headers; HEAD works', async () => {
  const r = await get('/');
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-security-policy') ?? '', /script-src 'self'/);
  assert.equal(r.headers.get('x-frame-options'), 'DENY');
  assert.equal((await get('/app.js', { method: 'HEAD' })).status, 200);
});

test('API: rate limit returns 429', async () => {
  const a = await startApi({ port: 0, defaultSet: 'devnet', allowedSets: ['devnet'], rateLimitPerMinute: 3, cacheTtlMs: 0 });
  try {
    const codes: number[] = [];
    for (let i = 0; i < 5; i++) codes.push((await fetch(`${a.url}/api/readiness/0x${(i + 1).toString(16).padStart(40, '0')}`)).status);
    assert.deepEqual(codes, [200, 200, 200, 429, 429]);
  } finally { a.server.close(); }
});

test('API: devnet set is refused unless explicitly allowed', () => {
  assert.throws(() => createApi({ defaultSet: 'devnet' }));
});

test('CLI: keygen → bind → devnet-send → verify on-chain → scan', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'qubix-'));
  // async: the devnet runs in this process, so a blocking spawn would deadlock
  const cli = (...args: string[]) => new Promise<{ status: number; stdout: string; stderr: string }>(res => {
    execFile(process.execPath, [new URL('../src/cli.ts', import.meta.url).pathname, ...args], { cwd: dir, env: { ...process.env, QUBIX_DEVNET_PORT: devPort } },
      (err, stdout, stderr) => res({ status: err ? (typeof err.code === 'number' ? err.code : 1) : 0, stdout, stderr }));
  });
  const owner = '0x9999999999999999999999999999999999999999';
  let r = await cli('keygen', '--out', 'k.json', '--alg', 'ML-DSA-44');
  assert.equal(r.status, 0, r.stderr);
  assert.equal(statSync(join(dir, 'k.json')).mode & 0o777, 0o600);
  assert.notEqual((await cli('keygen', '--out', 'k.json')).status, 0, 'refuses to overwrite');
  r = await cli('bind', '--key', 'k.json', '--owner', owner, '--network', 'dev-linea', '--out', 'b.json');
  assert.equal(r.status, 0, r.stderr);
  assert.equal(JSON.parse(readFileSync(join(dir, 'b.json'), 'utf8')).nonce, '0');
  r = await cli('devnet-send', '--binding', 'b.json');
  assert.equal(r.status, 0, r.stdout + r.stderr);
  r = await cli('verify', '--binding', 'b.json', '--network', 'dev-linea');
  assert.equal(r.status, 0, r.stdout);
  assert.match(r.stdout, /MATCHES/);
  r = await cli('scan', owner, '--set', 'devnet', '--json');
  const out = JSON.parse(r.stdout);
  assert.equal(out.readiness.pqRegistration, 'verified');
  assert.equal((await cli('bogus')).status, 1);
});

// ---- regression tests for the independent audit findings ----
import { DevChain } from '../src/devnet/devnet.ts';
import type { NetworkScan } from '../src/core/scanner.ts';

test('audit #2: an SLH-DSA registration counts as unverified, not invalid', async () => {
  const nets = getNetworks('devnet');
  const owner = '0x1212121212121212121212121212121212121212';
  const res = await fetch(nets[0].rpc, { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'qubix_devSend', params: [{ from: owner, to: nets[0].registry, data: (await import('../src/core/registry.ts')).calldata.registerKey(4, new Uint8Array(32).fill(9), new Uint8Array(7856).fill(1)) }] }) });
  assert.equal((await res.json()).result.status, 'success');
  const r = assess(owner, await scanAddress(owner, nets));
  assert.equal(r.pqRegistration, 'unverified');
  assert.ok(!r.findings.some(f => /INVALID/.test(f.text)));
});

test('audit #3: visible key with zero native balance is not reassured (tokens unchecked)', async () => {
  const owner = '0x1313131313131313131313131313131313131313';
  const scans: NetworkScan[] = getNetworks('devnet').map((n, i) => ({ network: n.key, name: n.name, chainId: n.chainId, symbol: n.symbol, ok: true, accountType: 'eoa', nonce: i === 0 ? 5 : 0, balanceWei: '0', revealsKey: i === 0 }));
  const r = assess(owner, scans);
  assert.equal(r.grade, 'C');
  assert.ok(r.findings.some(f => /ERC-20/.test(f.text)));
});

test('audit #6: any failed network caps A/B grades; majority failure gives "?"', () => {
  const base = (ok: boolean, i: number): NetworkScan => ({ network: 'n' + i, name: 'N' + i, chainId: i, symbol: 'ETH', ok, error: ok ? undefined : 'down', accountType: 'eoa', nonce: 0, balanceWei: '0', revealsKey: false });
  const one = assess(DEMO.hidden, Array.from({ length: 8 }, (_, i) => base(i !== 7, i)));
  assert.equal(one.grade, 'C');
  assert.match(one.label, /incomplete/);
  assert.equal(assess(DEMO.hidden, Array.from({ length: 8 }, (_, i) => base(i < 3, i))).grade, '?');
});

test('audit #1: key rotation is visible and dated by the new key', async () => {
  const chain = new DevChain(97);
  const { keygen, ML_DSA_44 } = await import('../src/crypto/mldsa.ts');
  const { createBinding } = await import('../src/core/binding.ts');
  const { calldata } = await import('../src/core/registry.ts');
  const owner = '0x1414141414141414141414141414141414141414';
  for (let i = 0; i < 2; i++) {
    const k = keygen(ML_DSA_44);
    const b = createBinding({ owner, chainId: 97, registry: chain.registry.address, algorithm: 1, publicKey: k.publicKey, nonce: i }, k.secretKey);
    chain.time += 1_000_000;
    assert.equal(chain.send(owner, chain.registry.address, calldata.registerKey(1, k.publicKey, Buffer.from(b.proof.slice(2), 'hex'))).status, 'success');
  }
  const rec = chain.registry.getRecord(owner);
  assert.ok(rec.keyRegisteredAt > rec.firstRegisteredAt, 'current key is dated by its own registration');
});

test('audit #5: a slow-dripping RPC times out instead of hanging', async () => {
  const { createServer } = await import('node:http');
  const { rpc } = await import('../src/core/rpc.ts');
  const srv = createServer((_q, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.write('{"jsonrpc":"2.0",'); /* never ends */ });
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', () => r()));
  const port = (srv.address() as { port: number }).port;
  const t = Date.now();
  await assert.rejects(rpc(`http://127.0.0.1:${port}`, 'eth_chainId', [], 500), /timed out/);
  assert.ok(Date.now() - t < 3000);
  srv.closeAllConnections(); srv.close();
});

test('audit #4: log lookup falls back to chunked ranges when the RPC refuses a full-range query', async () => {
  const { createServer } = await import('node:http');
  const d = new DevChain(80002);
  const { keygen, ML_DSA_44 } = await import('../src/crypto/mldsa.ts');
  const { createBinding } = await import('../src/core/binding.ts');
  const { calldata } = await import('../src/core/registry.ts');
  const owner = '0x1515151515151515151515151515151515151515';
  const k = keygen(ML_DSA_44);
  const b = createBinding({ owner, chainId: 80002, registry: d.registry.address, algorithm: 1, publicKey: k.publicKey, nonce: 0 }, k.secretKey);
  d.send(owner, d.registry.address, calldata.registerKey(1, k.publicKey, Buffer.from(b.proof.slice(2), 'hex')));
  d.block = 25_000; // registration log is at block 2; latest is far ahead
  const srv = createServer((q, res) => { let body = ''; q.on('data', c => body += c); q.on('end', () => {
    const m = JSON.parse(body); let result: unknown, error: unknown;
    if (m.method === 'eth_getLogs' && (m.params[0].fromBlock === 'earliest' || m.params[0].fromBlock === '0x0') && m.params[0].toBlock === 'latest') error = { code: -32005, message: 'query exceeds max block range' };
    else try { result = d.handle(m.method, m.params); } catch (e) { error = { code: -32000, message: (e as Error).message }; }
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(error ? { jsonrpc: '2.0', id: m.id, error } : { jsonrpc: '2.0', id: m.id, result }));
  }); });
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', () => r()));
  const port = (srv.address() as { port: number }).port;
  const net = { ...getNetworks('devnet').find(n => n.chainId === 80002)!, rpc: `http://127.0.0.1:${port}`, fromBlock: 'earliest' };
  const [s] = await scanAddress(owner, [net]);
  srv.close();
  assert.equal(s.registry?.proof?.valid, true, s.registry?.proofError ?? "proof missing");
});

test('audit #7/#8/#9/#10/#11: CLI and API hardening', async () => {
  assert.equal((await get('/api/readiness/%E0%A4%A')).status, 400, 'bad percent-escape → 400');
  const cd = (body: object) => get('/api/bindings/calldata', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  assert.equal((await cd({ algorithm: 2, publicKey: '0x' + '11'.repeat(1952), proof: '0x' })).status, 400, 'empty proof');
  assert.equal((await cd({ algorithm: 2, publicKey: '0x' + '11'.repeat(1952), proof: '0x' + '22'.repeat(3309), owner: DEMO.atRisk, chainId: 1, registry: DEMO.safe, nonce: 0 })).status, 400, 'non-verifying proof refused');
  const nets = getNetworks('devnet');
  const plain = await fetch(nets[0].rpc, { method: 'POST', headers: { 'content-type': 'text/plain' }, body: '{"jsonrpc":"2.0","id":1,"method":"eth_chainId"}' });
  assert.equal(plain.status, 415, 'devnet refuses simple cross-site POSTs');
});
