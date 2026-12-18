// Local devnet: 8 simulated EVM chains behind one JSON-RPC server, each with a QubixLedgerRegistry
// reference model. Lets you run the full flow (keygen → bind → register → scan) with no internet.
// It is a simulator for demos and tests, NOT a real chain.

import { createServer, type Server } from 'node:http';
import { checksumAddress, AbiReader, selector } from '../core/abi.ts';
import { toHex, fromHex } from '../crypto/bytes.ts';
import { RegistryModel, RegistryError, SIG, encodeRecordReturn, KEY_REGISTERED_TOPIC, type KeyRegisteredEvent } from '../core/registry.ts';
import { abiEncode } from '../core/abi.ts';
import { getNetworks, DEVNET_REGISTRY, DEVNET_PORT } from '../core/networks.ts';
import { createBinding } from '../core/binding.ts';
import * as mldsa from '../crypto/mldsa.ts';
import { keccak256 } from '../crypto/keccak.ts';
import { utf8 } from '../crypto/bytes.ts';

interface Account { nonce: number; balance: bigint; code: string }
interface Log { address: string; topics: string[]; data: string; blockNumber: string; transactionHash: string; logIndex: string }

export class DevChain {
  readonly chainId: number;
  readonly registry: RegistryModel;
  readonly accounts = new Map<string, Account>();
  readonly logs: Log[] = [];
  block = 1;
  time = 1_797_000_000; // fixed clock for reproducible demos

  constructor(chainId: number) {
    this.chainId = chainId;
    this.registry = new RegistryModel(DEVNET_REGISTRY, chainId);
  }

  acct(a: string): Account {
    const k = checksumAddress(a);
    let x = this.accounts.get(k);
    if (!x) { x = { nonce: 0, balance: 0n, code: '0x' }; this.accounts.set(k, x); }
    return x;
  }

  private sel = {
    registerKey: toHex(selector(SIG.registerKey)), markMigrated: toHex(selector(SIG.markMigrated)),
    revoke: toHex(selector(SIG.revoke)), getRecord: toHex(selector(SIG.getRecord)), nextNonce: toHex(selector(SIG.nextNonce)),
  };

  /** Simulate a transaction from `from` to the registry. Increments the sender nonce (revealing its key). */
  send(from: string, to: string, data: string): { status: 'success' | 'reverted'; error?: string; transactionHash: string } {
    const sender = checksumAddress(from);
    if (checksumAddress(to) !== this.registry.address) throw new Error('devnet: only registry calls are supported');
    const a = this.acct(sender);
    const txHash = toHex(keccak256(utf8(`${this.chainId}:${sender}:${a.nonce}:${data}`)));
    a.nonce++; this.block++; this.time += 12;
    const sel = data.slice(0, 10).toLowerCase(); const args = new AbiReader('0x' + data.slice(10));
    try {
      if (sel === this.sel.registerKey) {
        const ev = this.registry.registerKey(sender, Number(args.uint(0)), args.bytes(1), args.bytes(2), this.time);
        this.pushLog(ev, txHash);
      } else if (sel === this.sel.markMigrated) this.registry.markMigrated(sender, args.address(0), this.time);
      else if (sel === this.sel.revoke) this.registry.revoke(sender, this.time);
      else throw new RegistryError('UnknownSelector');
      return { status: 'success', transactionHash: txHash };
    } catch (e) {
      return { status: 'reverted', error: e instanceof RegistryError ? e.code : (e as Error).message, transactionHash: txHash };
    }
  }

  private pushLog(ev: KeyRegisteredEvent, txHash: string): void {
    const pad = (h: string) => '0x' + h.slice(2).toLowerCase().padStart(64, '0');
    this.logs.push({
      address: this.registry.address,
      topics: [KEY_REGISTERED_TOPIC, pad(ev.owner), pad('0x' + ev.algorithm.toString(16)), ev.keyHash],
      data: toHex(abiEncode([
        { type: 'uint', value: ev.nonce }, { type: 'bytes32', value: fromHex(ev.digest) }, { type: 'address', value: ev.verifier },
        { type: 'bytes', value: fromHex(ev.publicKey) }, { type: 'bytes', value: fromHex(ev.proof) },
      ])),
      blockNumber: '0x' + this.block.toString(16), transactionHash: txHash, logIndex: '0x0',
    });
  }

  handle(method: string, params: any[]): unknown {
    switch (method) {
      case 'eth_chainId': return '0x' + this.chainId.toString(16);
      case 'eth_blockNumber': return '0x' + this.block.toString(16);
      case 'eth_getTransactionCount': return '0x' + this.acct(params[0]).nonce.toString(16);
      case 'eth_getBalance': return '0x' + this.acct(params[0]).balance.toString(16);
      case 'eth_getCode': return checksumAddress(params[0]) === this.registry.address ? '0x6080604052' : this.acct(params[0]).code;
      case 'eth_call': {
        const { to, data } = params[0] ?? {};
        if (!to || checksumAddress(to) !== this.registry.address) return '0x';
        const sel = String(data).slice(0, 10).toLowerCase(); const args = new AbiReader('0x' + String(data).slice(10));
        if (sel === this.sel.getRecord) return encodeRecordReturn(this.registry.getRecord(args.address(0)));
        if (sel === this.sel.nextNonce) return toHex(abiEncode([{ type: 'uint', value: this.registry.getRecord(args.address(0)).nonce }]));
        throw new Error('execution reverted');
      }
      case 'eth_getLogs': {
        const f = params[0] ?? {};
        return this.logs.filter(l => {
          if (f.address && l.address.toLowerCase() !== String(f.address).toLowerCase()) return false;
          const ts: (string | null)[] = f.topics ?? [];
          return ts.every((t, i) => t === null || t === undefined || (l.topics[i] ?? '').toLowerCase() === t.toLowerCase());
        });
      }
      case 'qubix_devSend': {
        const { from, to, data } = params[0] ?? {};
        return this.send(from, to, data);
      }
      default: throw new Error(`method not supported by devnet: ${method}`);
    }
  }
}

export function createDevnet(): Map<number, DevChain> {
  const chains = new Map<number, DevChain>();
  for (const n of getNetworks('devnet')) chains.set(n.chainId, new DevChain(n.chainId));
  return chains;
}

// ---- demo scenario ----
export const DEMO = {
  atRisk: '0x1111111111111111111111111111111111111111',
  registered: '0x2222222222222222222222222222222222222222',
  migrated: '0x3333333333333333333333333333333333333333',
  safe: '0x4444444444444444444444444444444444444444',
  hidden: '0x5555555555555555555555555555555555555555',
  forged: '0x6666666666666666666666666666666666666666',
  delegated: '0x7777777777777777777777777777777777777777',
} as const;

const ETH = 10n ** 18n;
const seedFor = (label: string) => keccak256(utf8(`qubix-devnet-demo:${label}`));

function registerReal(chain: DevChain, owner: string, params: mldsa.MLDSAParams, algId: number, label: string): void {
  const k = mldsa.keygen(params, seedFor(label));
  const nonce = chain.registry.getRecord(owner).nonce;
  const b = createBinding({ owner, chainId: chain.chainId, registry: chain.registry.address, algorithm: algId, publicKey: k.publicKey, nonce }, k.secretKey);
  const data = '0x' + toHex(selector(SIG.registerKey), false) + toHex(abiEncode([{ type: 'uint', value: algId }, { type: 'bytes', value: fromHex(b.publicKey) }, { type: 'bytes', value: fromHex(b.proof) }]), false);
  const r = chain.send(owner, chain.registry.address, data);
  if (r.status !== 'success') throw new Error(`demo seed failed: ${r.error}`);
}

export function seedDemo(chains: Map<number, DevChain>): void {
  const by = (family: string) => {
    const n = getNetworks('devnet').find(x => x.family === family)!;
    return chains.get(n.chainId)!;
  };
  const eth = by('ethereum'), base = by('base'), poly = by('polygon'), arb = by('arbitrum'), bsc = by('bsc');

  // F: exposed key, funds, nothing registered
  eth.acct(DEMO.atRisk).nonce = 42; eth.acct(DEMO.atRisk).balance = 125n * ETH / 10n;
  poly.acct(DEMO.atRisk).balance = 3000n * ETH;

  // D: exposed, funds, valid ML-DSA-65 registration
  base.acct(DEMO.registered).balance = 4n * ETH;
  registerReal(eth, DEMO.registered, mldsa.ML_DSA_65, 2, 'registered');

  // A: registered ML-DSA-44, migrated to a smart account, no funds left
  registerReal(eth, DEMO.migrated, mldsa.ML_DSA_44, 1, 'migrated');
  eth.send(DEMO.migrated, eth.registry.address, '0x' + toHex(selector(SIG.markMigrated), false) + toHex(abiEncode([{ type: 'address', value: DEMO.safe }]), false));

  // R: smart contract account
  for (const c of chains.values()) c.acct(DEMO.safe).code = '0x608060405260043610';
  eth.acct(DEMO.safe).balance = 50n * ETH;

  // C: funded, never sent a transaction
  arb.acct(DEMO.hidden).balance = 2n * ETH;

  // F + invalid proof: registry accepted a forged proof (no on-chain verification), Qubix flags it
  const k = mldsa.keygen(mldsa.ML_DSA_65, seedFor('forged'));
  const forgedProof = new Uint8Array(mldsa.ML_DSA_65.signatureBytes).fill(7);
  eth.send(DEMO.forged, eth.registry.address, '0x' + toHex(selector(SIG.registerKey), false) + toHex(abiEncode([{ type: 'uint', value: 2 }, { type: 'bytes', value: k.publicKey }, { type: 'bytes', value: forgedProof }]), false));
  eth.acct(DEMO.forged).balance = 1n * ETH;

  // EIP-7702 delegated EOA with funds
  const d = bsc.acct(DEMO.delegated); d.code = '0xef0100' + DEMO.safe.slice(2); d.nonce = 3; d.balance = 7n * ETH;
}

export function startDevnet(port = DEVNET_PORT, opts: { seed?: boolean; host?: string } = {}): Promise<{ server: Server; chains: Map<number, DevChain>; url: string }> {
  const chains = createDevnet();
  if (opts.seed !== false) seedDemo(chains);
  const server = createServer((req, res) => {
    const m = /^\/rpc\/(\d+)$/.exec(req.url ?? '');
    const chain = m ? chains.get(Number(m[1])) : undefined;
    if (req.method !== 'POST' || !chain) { res.writeHead(404).end(); return; }
    // JSON content type forces a CORS preflight, so random web pages cannot drive the simulator
    if (!(req.headers['content-type'] ?? '').startsWith('application/json')) { res.writeHead(415).end(); return; }
    let body = '';
    req.on('data', c => { body += c; if (body.length > 1_000_000) req.destroy(); });
    req.on('end', () => {
      let id: unknown = null;
      try {
        const msg = JSON.parse(body); id = msg.id;
        const result = chain.handle(msg.method, msg.params ?? []);
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ jsonrpc: '2.0', id, result }));
      } catch (e) {
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32000, message: (e as Error).message } }));
      }
    });
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, opts.host ?? '127.0.0.1', () => {
      const addr = server.address();
      const p = typeof addr === 'object' && addr ? addr.port : port;
      resolve({ server, chains, url: `http://127.0.0.1:${p}` });
    });
  });
}
