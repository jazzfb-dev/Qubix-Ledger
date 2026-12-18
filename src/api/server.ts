// Qubix Ledger Security API + dashboard host. Zero dependencies (node:http).
// The API never receives private keys: it scans public chain data and verifies public proofs.

import { createServer, type IncomingMessage, type ServerResponse, type Server } from 'node:http';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { isAddress, checksumAddress } from '../core/abi.ts';
import { getNetworks, loadConfig, type NetworkSet, type QubixConfig } from '../core/networks.ts';
import { scanAddress } from '../core/scanner.ts';
import { assess } from '../core/readiness.ts';
import { verifyBinding } from '../core/binding.ts';
import { ALGORITHMS, algorithmById } from '../core/algorithms.ts';
import { calldata, MAX_PROOF_LENGTH } from '../core/registry.ts';
import { fromHex } from '../crypto/bytes.ts';

const DASHBOARD_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'dashboard');
const STATIC: Record<string, { file: string; type: string }> = {
  '/': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/app.js': { file: 'app.js', type: 'text/javascript; charset=utf-8' },
  '/styles.css': { file: 'styles.css', type: 'text/css; charset=utf-8' },
};
const MAX_BODY = 64 * 1024;
const SETS: NetworkSet[] = ['mainnet', 'testnet'];  // devnet only when explicitly allowed (it targets localhost)

export interface ServerOptions {
  port?: number;
  host?: string;
  defaultSet?: NetworkSet;
  allowedSets?: NetworkSet[];
  config?: QubixConfig;
  rateLimitPerMinute?: number;
  cacheTtlMs?: number;
  corsOrigin?: string;
}

class HttpError extends Error {
  readonly status: number;
  constructor(status: number, msg: string) { super(msg); this.status = status; }
}

function send(res: ServerResponse, status: number, body: unknown, cors?: string): void {
  const headers: Record<string, string> = {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  };
  if (cors) headers['access-control-allow-origin'] = cors;
  res.writeHead(status, headers).end(JSON.stringify(body, null, 2));
}

async function readJson(req: IncomingMessage): Promise<any> {
  if (!(req.headers['content-type'] ?? '').startsWith('application/json')) throw new HttpError(415, 'content-type must be application/json');
  let size = 0; const chunks: Buffer[] = [];
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > MAX_BODY) throw new HttpError(413, `body larger than ${MAX_BODY} bytes`);
    chunks.push(c as Buffer);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { throw new HttpError(400, 'invalid JSON'); }
}

export function createApi(opts: ServerOptions = {}): Server {
  const cfg = opts.config ?? loadConfig();
  const allowed = opts.allowedSets ?? SETS;
  const defaultSet = opts.defaultSet ?? 'testnet';
  if (!allowed.includes(defaultSet)) throw new Error(`default set ${defaultSet} is not in allowedSets`);
  const limit = opts.rateLimitPerMinute ?? 30;
  const ttl = opts.cacheTtlMs ?? 30_000;
  const hits = new Map<string, number[]>();
  const cache = new Map<string, { at: number; value: unknown }>();
  const inflight = new Map<string, Promise<unknown>>();

  const rateLimited = (ip: string): boolean => {
    const now = Date.now();
    const arr = (hits.get(ip) ?? []).filter(t => now - t < 60_000);
    arr.push(now); hits.set(ip, arr);
    if (hits.size > 10_000) for (const [k, v] of hits) if (now - v[v.length - 1] > 60_000) hits.delete(k);
    return arr.length > limit;
  };

  const pickSet = (u: URL): NetworkSet => {
    const s = (u.searchParams.get('set') ?? defaultSet) as NetworkSet;
    if (!allowed.includes(s)) throw new HttpError(400, `set must be one of: ${allowed.join(', ')}`);
    return s;
  };

  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const u = new URL(req.url ?? '/', 'http://localhost');
    const path = u.pathname;
    const ip = req.socket.remoteAddress ?? 'unknown';

    if ((req.method === 'GET' || req.method === 'HEAD') && STATIC[path]) {
      const s = STATIC[path];
      res.writeHead(200, {
        'content-type': s.type, 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer',
        'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
      }).end(req.method === 'HEAD' ? undefined : readFileSync(join(DASHBOARD_DIR, s.file)));
      return;
    }
    if (req.method === 'OPTIONS' && opts.corsOrigin) {
      res.writeHead(204, { 'access-control-allow-origin': opts.corsOrigin, 'access-control-allow-methods': 'GET, POST', 'access-control-allow-headers': 'content-type' }).end();
      return;
    }
    if (!path.startsWith('/api/')) throw new HttpError(404, 'not found');

    if (req.method === 'GET' && path === '/api/health') return send(res, 200, { ok: true, service: 'qubix-ledger-security-api', version: '0.2.0' }, opts.corsOrigin);
    if (req.method === 'GET' && path === '/api/algorithms')
      return send(res, 200, ALGORITHMS.map(({ mldsa, ...a }) => a), opts.corsOrigin);
    if (req.method === 'GET' && path === '/api/networks') {
      const set = pickSet(u);
      return send(res, 200, { set, sets: allowed, networks: getNetworks(set, cfg).map(n => ({ key: n.key, name: n.name, chainId: n.chainId, symbol: n.symbol, registry: n.registry ?? null })) }, opts.corsOrigin);
    }

    const m = /^\/api\/readiness\/([^/]+)$/.exec(path);
    if (req.method === 'GET' && m) {
      let addr: string;
      try { addr = decodeURIComponent(m[1]); } catch { throw new HttpError(400, 'malformed address'); }
      if (!isAddress(addr)) throw new HttpError(400, 'address must be 0x followed by 40 hex characters');
      let owner: string;
      try { owner = checksumAddress(addr); } catch { throw new HttpError(400, 'address checksum is invalid'); }
      const set = pickSet(u);
      const key = `${set}:${owner}`;
      const hit = cache.get(key);
      if (hit && Date.now() - hit.at < ttl) return send(res, 200, hit.value, opts.corsOrigin);
      if (rateLimited(ip)) throw new HttpError(429, 'rate limit exceeded, try again in a minute');
      let p = inflight.get(key);
      if (!p) {
        p = (async () => {
          const scans = await scanAddress(owner, getNetworks(set, cfg), { trustedVerifiers: cfg.trustedVerifiers, timeoutMs: 12_000 });
          return { set, scannedAt: new Date().toISOString(), readiness: assess(owner, scans), networks: scans };
        })().finally(() => inflight.delete(key));
        inflight.set(key, p);
      }
      const value = await p;
      cache.set(key, { at: Date.now(), value });
      if (cache.size > 5_000) cache.delete(cache.keys().next().value!);
      return send(res, 200, value, opts.corsOrigin);
    }

    if (req.method === 'POST' && path === '/api/bindings/verify') {
      if (rateLimited(ip)) throw new HttpError(429, 'rate limit exceeded');
      const b = await readJson(req);
      for (const f of ['owner', 'chainId', 'registry', 'algorithm', 'nonce', 'publicKey', 'proof'])
        if (b?.[f] === undefined) throw new HttpError(400, `missing field: ${f}`);
      return send(res, 200, verifyBinding(b), opts.corsOrigin);
    }

    if (req.method === 'POST' && path === '/api/bindings/calldata') {
      if (rateLimited(ip)) throw new HttpError(429, 'rate limit exceeded');
      const b = await readJson(req);
      const alg = algorithmById(Number(b?.algorithm));
      if (!alg) throw new HttpError(400, 'unknown algorithm');
      let pk: Uint8Array, proof: Uint8Array;
      try { pk = fromHex(String(b.publicKey)); proof = fromHex(String(b.proof)); } catch (e) { throw new HttpError(400, (e as Error).message); }
      if (pk.length !== alg.publicKeyBytes) throw new HttpError(400, `public key must be ${alg.publicKeyBytes} bytes`);
      if (proof.length === 0 || proof.length > MAX_PROOF_LENGTH) throw new HttpError(400, `proof must be 1-${MAX_PROOF_LENGTH} bytes`);
      // If the caller supplies the binding context, refuse to build calldata for a proof that does not verify.
      if (b.owner !== undefined) {
        const v = verifyBinding({ owner: b.owner, chainId: b.chainId, registry: b.registry, algorithm: alg.id, nonce: b.nonce, publicKey: b.publicKey, proof: b.proof });
        if (!v.valid && !v.unsupported) throw new HttpError(400, `proof does not verify: ${v.reason}`);
      }
      return send(res, 200, { function: 'registerKey(uint8,bytes,bytes)', data: calldata.registerKey(alg.id, pk, proof) }, opts.corsOrigin);
    }

    throw new HttpError(404, 'not found');
  };

  return createServer((req, res) => {
    handle(req, res).catch(e => {
      const status = e instanceof HttpError ? e.status : 500;
      if (status === 500) console.error('[qubix-api]', e);
      if (!res.headersSent) send(res, status, { error: status === 500 ? 'internal error' : (e as Error).message }, opts.corsOrigin);
    });
  });
}

export function startApi(opts: ServerOptions = {}): Promise<{ server: Server; url: string }> {
  const server = createApi(opts);
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(opts.port ?? 8787, opts.host ?? '127.0.0.1', () => {
      const a = server.address();
      const port = typeof a === 'object' && a ? a.port : opts.port;
      resolve({ server, url: `http://${opts.host ?? '127.0.0.1'}:${port}` });
    });
  });
}
