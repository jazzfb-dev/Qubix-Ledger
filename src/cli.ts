#!/usr/bin/env node
// Qubix Ledger CLI. Run with: node src/cli.ts <command> [options]   (Node >= 22.18, no install needed)

import { readFileSync, writeFileSync, existsSync, chmodSync, statSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { keygen } from './crypto/mldsa.ts';
import { fromHex, toHex } from './crypto/bytes.ts';
import { ALGORITHMS, DEFAULT_ALGORITHM, algorithmById, algorithmByName } from './core/algorithms.ts';
import { createBinding, verifyBinding, type BindingProof } from './core/binding.ts';
import { checksumAddress } from './core/abi.ts';
import { getNetworks, findNetwork, loadConfig, type NetworkSet } from './core/networks.ts';
import { calldata, decodeRecord } from './core/registry.ts';
import { rpc, hexToBigInt } from './core/rpc.ts';
import { scanAddress } from './core/scanner.ts';
import { assess, formatUnits } from './core/readiness.ts';
import { startApi } from './api/server.ts';
import { startDevnet, DEMO } from './devnet/devnet.ts';

const HELP = `Qubix Ledger CLI v0.2 — post-quantum key registry & exposure scanner for 8 EVM networks

Usage: node src/cli.ts <command> [options]

  keygen   --out key.json [--alg ML-DSA-65] [--force]
           Generate a post-quantum key. The file holds your secret seed (mode 0600): back it up offline.
  bind     --key key.json --owner 0xYOU --network <key|chainId> [--nonce N] [--out binding.json]
           Sign the EIP-712 binding digest with your PQ key. Prints the registerKey transaction to send
           from --owner with your own wallet. Nonce is read from the registry unless --nonce is given.
  verify   --binding binding.json [--network <key>]   Verify a proof (and the on-chain record, if --network).
  scan     <address> [--set mainnet|testnet|devnet] [--json]   Quantum-exposure report across 8 networks.
  serve    [--port 8787] [--host 127.0.0.1] [--set testnet]   Security API + dashboard.
  devnet   [--port 8545] [--api-port 8787]   Local 8-chain simulator with demo accounts + API + dashboard.
  devnet-send --binding binding.json   Submit a binding to the local devnet as its owner.
  networks [--set testnet]    List networks and registry addresses.
  algorithms                  List supported algorithms.

Env: QUBIX_REGISTRY, QUBIX_RPC_<NETWORK>, QUBIX_REGISTRY_<NETWORK>, QUBIX_CONFIG (qubix.config.json)`;

function die(msg: string): never { console.error(`error: ${msg}`); process.exit(1); }

function parseSet(s: string | undefined, def: NetworkSet = 'testnet'): NetworkSet {
  const v = (s ?? def) as NetworkSet;
  if (!['mainnet', 'testnet', 'devnet'].includes(v)) die('--set must be mainnet, testnet or devnet');
  return v;
}

interface KeyFile { qubix: 'pq-key'; version: 1; algorithm: number; algorithmName: string; seed: string; publicKey: string; created: string }

function loadKey(path: string): { alg: number; seed: Uint8Array; publicKey: Uint8Array; secretKey: Uint8Array } {
  if (process.platform !== 'win32' && (statSync(path).mode & 0o077) !== 0)
    console.error(`warning: ${path} is readable by other users; run: chmod 600 ${path}`);
  const k = JSON.parse(readFileSync(path, 'utf8')) as KeyFile;
  if (k.qubix !== 'pq-key') die(`${path} is not a Qubix key file`);
  const alg = algorithmById(k.algorithm);
  if (!alg?.mldsa) die(`unsupported algorithm in key file: ${k.algorithm}`);
  const kp = keygen(alg.mldsa, fromHex(k.seed));
  if (toHex(kp.publicKey) !== k.publicKey.toLowerCase()) die('key file corrupted: seed does not match public key');
  return { alg: alg.id, seed: kp.seed, publicKey: kp.publicKey, secretKey: kp.secretKey };
}

async function cmdKeygen(a: Record<string, any>) {
  const out = a.out ?? die('--out is required');
  if (existsSync(out) && !a.force) die(`${out} exists (use --force to overwrite)`);
  const alg = a.alg ? algorithmByName(a.alg) : algorithmById(DEFAULT_ALGORITHM);
  if (!alg?.mldsa) die(`--alg must be one of: ${ALGORITHMS.filter(x => x.mldsa).map(x => x.name).join(', ')}`);
  const k = keygen(alg.mldsa);
  const file: KeyFile = { qubix: 'pq-key', version: 1, algorithm: alg.id, algorithmName: alg.name, seed: toHex(k.seed), publicKey: toHex(k.publicKey), created: new Date().toISOString() };
  // 'wx' fails if the file appeared since the check (no overwrite race); chmod also fixes --force overwrites
  writeFileSync(out, JSON.stringify(file, null, 2) + '\n', { mode: 0o600, flag: a.force ? 'w' : 'wx' });
  if (process.platform !== 'win32') chmodSync(out, 0o600);
  console.log(`Generated ${alg.name} key → ${out} (permissions 600)`);
  console.log(`Public key hash: ${toHex((await import('./crypto/keccak.ts')).keccak256(k.publicKey))}`);
  console.log('Keep this file secret and backed up offline. Anyone with it can sign as your post-quantum key.');
}

async function readNonce(net: ReturnType<typeof findNetwork>, owner: string): Promise<number> {
  if (!net?.registry) die(`no registry address configured for ${net?.key}; set QUBIX_REGISTRY or pass --nonce`);
  const code = await rpc<string>(net.rpc, 'eth_getCode', [net.registry, 'latest']);
  if (code === '0x') die(`registry ${net.registry} is not deployed on ${net.name}`);
  return decodeRecord(await rpc<string>(net.rpc, 'eth_call', [{ to: net.registry, data: calldata.getRecord(owner) }, 'latest'])).nonce;
}

async function cmdBind(a: Record<string, any>) {
  const key = loadKey(a.key ?? die('--key is required'));
  const owner = checksumAddress(a.owner ?? die('--owner is required'));
  const net = findNetwork(String(a.network ?? die('--network is required')));
  if (!net) die(`unknown network ${a.network}; see: node src/cli.ts networks --set testnet`);
  const registry = a.registry ? checksumAddress(a.registry) : net.registry ?? die('no registry configured; set QUBIX_REGISTRY or pass --registry');
  const nonce = a.nonce !== undefined ? Number(a.nonce) : await readNonce({ ...net, registry }, owner);
  if (!Number.isSafeInteger(nonce) || nonce < 0) die('--nonce must be a non-negative integer');
  const b = createBinding({ owner, chainId: net.chainId, registry, algorithm: key.alg, publicKey: key.publicKey, nonce }, key.secretKey);
  const out = a.out ?? 'binding.json';
  writeFileSync(out, JSON.stringify(b, null, 2) + '\n');
  console.log(`Binding proof (${b.algorithmName}, nonce ${b.nonce}) for ${owner} on ${net.name} → ${out}`);
  console.log(`Verifies: ${verifyBinding(b).valid}`);
  console.log('\nSend this transaction FROM the owner address with your own wallet:');
  console.log(`  to:   ${registry}\n  data: ${calldata.registerKey(b.algorithm, fromHex(b.publicKey), fromHex(b.proof)).slice(0, 74)}… (${(calldata.registerKey(b.algorithm, fromHex(b.publicKey), fromHex(b.proof)).length - 2) / 2} bytes)`);
  console.log(`\nWith Foundry:\n  cast send ${registry} "registerKey(uint8,bytes,bytes)" ${b.algorithm} $(jq -r .publicKey ${out}) $(jq -r .proof ${out}) --rpc-url ${net.rpc} --account <your-keystore>`);
  console.log('\nNote: sending this transaction reveals the owner\'s ECDSA public key if it has never sent one before.');
}

async function cmdVerify(a: Record<string, any>) {
  const b = JSON.parse(readFileSync(a.binding ?? die('--binding is required'), 'utf8')) as BindingProof;
  const r = verifyBinding(b);
  console.log(r.valid ? `VALID ${r.algorithm} binding for ${b.owner} (chain ${b.chainId}, nonce ${b.nonce})` : `INVALID: ${r.reason}`);
  if (a.network) {
    const net = findNetwork(String(a.network));
    if (!net?.registry) die('network has no registry configured');
    if (String(net.chainId) !== String(b.chainId) || net.registry.toLowerCase() !== b.registry.toLowerCase())
      die(`binding is for chain ${b.chainId} / registry ${b.registry}, not ${net.name} / ${net.registry}`);
    const rec = decodeRecord(await rpc<string>(net.rpc, 'eth_call', [{ to: net.registry, data: calldata.getRecord(b.owner) }, 'latest']));
    const live = rec.status === 'Active' || rec.status === 'Migrated';
    const matches = live && rec.keyHash === b.keyHash.toLowerCase() && rec.nonce - 1 === Number(b.nonce);
    console.log(`On-chain record on ${net.name}: ${rec.status} (nonce ${rec.nonce}), ${matches ? 'current key MATCHES this binding' : 'does NOT match this binding (different key, nonce, or not active)'}`);
    if (!matches) process.exitCode = 2;
  }
  if (!r.valid) process.exitCode = 2;
}

async function cmdScan(a: Record<string, any>, pos: string[]) {
  const address = pos[0] ?? die('usage: scan <address>');
  const set = parseSet(a.set);
  const cfg = loadConfig();
  const scans = await scanAddress(checksumAddress(address), getNetworks(set, cfg), { trustedVerifiers: cfg.trustedVerifiers });
  const r = assess(checksumAddress(address), scans);
  if (a.json) { console.log(JSON.stringify({ readiness: r, networks: scans }, null, 2)); return; }
  console.log(`\nQubix Ledger readiness for ${r.address} (${set})\n`);
  console.log(`  Grade ${r.grade} — ${r.label}${r.score !== null ? ` (${r.score}/100)` : ''}\n  ${r.summary}\n`);
  for (const s of scans) {
    if (!s.ok) { console.log(`  ${s.name.padEnd(20)} unreachable: ${s.error}`); continue; }
    const reg = s.registry?.record && s.registry.record.status !== 'None' ? `${s.registry.record.status}/${s.registry.proof ? (s.registry.proof.valid ? 'proof ok' : 'PROOF INVALID') : 'proof ?'}` : s.registry?.deployed ? '-' : 'no registry';
    console.log(`  ${s.name.padEnd(20)} ${String(s.accountType).padEnd(8)} txs ${String(s.nonce).padStart(5)}  ${(formatUnits(s.balanceWei!) + ' ' + s.symbol).padEnd(18)} key visible: ${s.revealsKey === null ? 'n/a' : s.revealsKey ? 'YES' : 'no '}  ${reg}`);
  }
  console.log('\nFindings:'); for (const f of r.findings) console.log(`  [${f.severity}] ${f.text}`);
  if (r.actions.length) { console.log('\nActions:'); r.actions.forEach((x, i) => console.log(`  ${i + 1}. ${x}`)); }
}

async function cmdServe(a: Record<string, any>) {
  const set = parseSet(a.set);
  if (set === 'devnet') die('use the devnet command to serve the devnet');
  const { url } = await startApi({ port: Number(a.port ?? 8787), host: a.host ?? '127.0.0.1', defaultSet: set });
  console.log(`Qubix Ledger API + dashboard: ${url}`);
}

async function cmdDevnet(a: Record<string, any>) {
  const port = Number(a.port ?? 8545);
  process.env.QUBIX_DEVNET_PORT = String(port);
  const dev = await startDevnet(port);
  const api = await startApi({ port: Number(a['api-port'] ?? 8787), defaultSet: 'devnet', allowedSets: ['devnet', 'testnet', 'mainnet'] });
  console.log(`Devnet (8 simulated chains): ${dev.url}/rpc/<chainId>`);
  console.log(`Dashboard + API:             ${api.url}`);
  console.log('Demo accounts:'); for (const [k, v] of Object.entries(DEMO)) console.log(`  ${k.padEnd(11)} ${v}`);
  console.log('Simulator only — not a real chain. Ctrl+C to stop.');
}

async function cmdDevnetSend(a: Record<string, any>) {
  const b = JSON.parse(readFileSync(a.binding ?? die('--binding is required'), 'utf8')) as BindingProof;
  const net = getNetworks('devnet').find(n => String(n.chainId) === String(b.chainId)) ?? die('binding chainId is not a devnet chain');
  const r = await rpc<{ status: string; error?: string; transactionHash: string }>(net.rpc, 'qubix_devSend', [{ from: b.owner, to: b.registry, data: calldata.registerKey(b.algorithm, fromHex(b.publicKey), fromHex(b.proof)) }]);
  console.log(r.status === 'success' ? `Registered on ${net.name} (tx ${r.transactionHash})` : `Reverted: ${r.error}`);
  if (r.status !== 'success') process.exitCode = 1;
}

function cmdNetworks(a: Record<string, any>) {
  for (const n of getNetworks(parseSet(a.set))) console.log(`${n.key.padEnd(18)} ${String(n.chainId).padEnd(9)} ${n.symbol.padEnd(5)} registry: ${n.registry ?? '(not configured)'}  ${n.rpc}`);
}

function cmdAlgorithms() {
  for (const x of ALGORITHMS) console.log(`${String(x.id).padEnd(3)} ${x.name.padEnd(20)} ${x.standard.padEnd(17)} pk ${String(x.publicKeyBytes).padStart(4)} B  sig ≤${String(x.maxSignatureBytes).padStart(5)} B  ${x.verifiable ? 'verifiable' : x.note ?? ''}`);
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  if (!cmd || cmd === 'help' || cmd === '--help' || cmd === '-h') { console.log(HELP); return; }
  const { values, positionals } = parseArgs({
    args: rest, allowPositionals: true, strict: true,
    options: {
      out: { type: 'string' }, alg: { type: 'string' }, force: { type: 'boolean' }, key: { type: 'string' }, owner: { type: 'string' },
      network: { type: 'string' }, nonce: { type: 'string' }, registry: { type: 'string' }, binding: { type: 'string' },
      set: { type: 'string' }, json: { type: 'boolean' }, port: { type: 'string' }, host: { type: 'string' }, 'api-port': { type: 'string' },
    },
  });
  switch (cmd) {
    case 'keygen': return cmdKeygen(values);
    case 'bind': return cmdBind(values);
    case 'verify': return cmdVerify(values);
    case 'scan': return cmdScan(values, positionals);
    case 'serve': return cmdServe(values);
    case 'devnet': return cmdDevnet(values);
    case 'devnet-send': return cmdDevnetSend(values);
    case 'networks': return cmdNetworks(values);
    case 'algorithms': return cmdAlgorithms();
    default: die(`unknown command "${cmd}" (try --help)`);
  }
}

main().catch(e => die(e instanceof Error ? e.message : String(e)));
