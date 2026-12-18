// Multi-chain quantum-exposure scanner.
// For one address on each network: account type, nonce, native balance, and Qubix registry state
// (including off-chain verification of the published binding proof).

import { checksumAddress } from './abi.ts';
import { rpc, hexToBigInt } from './rpc.ts';
import { calldata, decodeRecord, decodeKeyRegistered, KEY_REGISTERED_TOPIC, ZERO_ADDRESS, type RegistryRecord } from './registry.ts';
import { verifyBinding, type VerifyResult } from './binding.ts';
import { algorithmById } from './algorithms.ts';
import type { Network } from './networks.ts';

export type AccountType = 'eoa' | 'eip7702' | 'contract';

export interface RegistryView {
  deployed: boolean;
  address: string;
  record?: RegistryRecord;
  algorithmName?: string;
  proof?: VerifyResult & { source: 'event-log' };
  proofError?: string;
  trustedVerifier?: boolean;
}

export interface NetworkScan {
  network: string;
  name: string;
  chainId: number;
  symbol: string;
  ok: boolean;
  error?: string;
  accountType?: AccountType;
  delegate?: string;
  nonce?: number;
  balanceWei?: string;
  /** true: this chain's history reveals the ECDSA public key. null: not applicable (contract). */
  revealsKey?: boolean | null;
  registry?: RegistryView;
}

export interface ScanOptions {
  timeoutMs?: number;
  trustedVerifiers?: string[];
  /** skip proof verification (faster) */
  skipProofs?: boolean;
}

const EIP7702_PREFIX = '0xef0100';

function classify(code: string): { type: AccountType; delegate?: string } {
  const c = code.toLowerCase();
  if (c === '0x' || c === '') return { type: 'eoa' };
  if (c.startsWith(EIP7702_PREFIX) && c.length === 2 + 46) return { type: 'eip7702', delegate: checksumAddress('0x' + c.slice(8)) };
  return { type: 'contract' };
}

type RawLog = { topics: string[]; data: string; blockNumber?: string; transactionHash?: string };
const LOG_CHUNK = 10_000n;
const LOG_MAX_CHUNKS = 60;

/** Try the configured range first; if the RPC refuses it (range caps are common on public RPCs),
 *  walk backwards from the latest block in fixed-size chunks until a match is found. */
async function getLogsWithFallback(n: Network, filter: object, t?: number): Promise<RawLog[]> {
  try {
    return await rpc<RawLog[]>(n.rpc, 'eth_getLogs', [{ ...filter, fromBlock: n.fromBlock, toBlock: 'latest' }], t);
  } catch (first) {
    const latest = hexToBigInt(await rpc<string>(n.rpc, 'eth_blockNumber', [], t));
    const floor = /^0x[0-9a-f]+$/i.test(n.fromBlock) ? BigInt(n.fromBlock) : 0n;
    let to = latest;
    for (let i = 0; i < LOG_MAX_CHUNKS && to >= floor; i++) {
      const from = to - LOG_CHUNK + 1n > floor ? to - LOG_CHUNK + 1n : floor;
      const logs = await rpc<RawLog[]>(n.rpc, 'eth_getLogs', [{ ...filter, fromBlock: '0x' + from.toString(16), toBlock: '0x' + to.toString(16) }], t);
      if (logs.length) return logs;
      if (from === floor) break;
      to = from - 1n;
    }
    throw new Error(`${(first as Error).message}; chunked search of the last ${LOG_MAX_CHUNKS * Number(LOG_CHUNK)} blocks found nothing — set fromBlock to the registry deployment block`);
  }
}

async function scanRegistry(n: Network, owner: string, opts: ScanOptions): Promise<RegistryView | undefined> {
  if (!n.registry) return undefined;
  const t = opts.timeoutMs;
  const code = await rpc<string>(n.rpc, 'eth_getCode', [n.registry, 'latest'], t);
  if (!code || code === '0x') return { deployed: false, address: n.registry };
  const record = decodeRecord(await rpc<string>(n.rpc, 'eth_call', [{ to: n.registry, data: calldata.getRecord(owner) }, 'latest'], t));
  const view: RegistryView = { deployed: true, address: n.registry, record, algorithmName: algorithmById(record.algorithm)?.name };
  if (record.status === 'None') return view;
  const trusted = (opts.trustedVerifiers ?? []).map(a => a.toLowerCase());
  view.trustedVerifier = record.verifier !== ZERO_ADDRESS && trusted.includes(record.verifier.toLowerCase());
  if (opts.skipProofs) return view;
  try {
    const ownerTopic = '0x' + owner.slice(2).toLowerCase().padStart(64, '0');
    const filter = { address: n.registry, topics: [KEY_REGISTERED_TOPIC, ownerTopic, null, record.keyHash] };
    const logs = await getLogsWithFallback(n, filter, opts.timeoutMs);
    // the current key was registered with nonce = record.nonce - 1
    const ev = logs.map(decodeKeyRegistered).filter(e => e.nonce === record.nonce - 1).pop();
    if (!ev) { view.proofError = 'KeyRegistered event for the current key not found (check fromBlock)'; return view; }
    const res = verifyBinding({ owner, chainId: n.chainId, registry: n.registry, algorithm: ev.algorithm, nonce: ev.nonce, publicKey: ev.publicKey, proof: ev.proof, keyHash: record.keyHash });
    if (res.valid && res.digest !== ev.digest) view.proof = { valid: false, reason: 'event digest mismatch', source: 'event-log' };
    else view.proof = { ...res, source: 'event-log' };
  } catch (e) {
    view.proofError = `could not fetch proof: ${(e as Error).message}`;
  }
  return view;
}

export async function scanNetwork(n: Network, address: string, opts: ScanOptions = {}): Promise<NetworkScan> {
  const owner = checksumAddress(address);
  const base = { network: n.key, name: n.name, chainId: n.chainId, symbol: n.symbol };
  try {
    const t = opts.timeoutMs;
    const [chainIdHex, nonceHex, balHex, code] = await Promise.all([
      rpc<string>(n.rpc, 'eth_chainId', [], t),
      rpc<string>(n.rpc, 'eth_getTransactionCount', [owner, 'latest'], t),
      rpc<string>(n.rpc, 'eth_getBalance', [owner, 'latest'], t),
      rpc<string>(n.rpc, 'eth_getCode', [owner, 'latest'], t),
    ]);
    if (Number(hexToBigInt(chainIdHex)) !== n.chainId) throw new Error(`RPC reports chainId ${Number(hexToBigInt(chainIdHex))}, expected ${n.chainId}`);
    const nonce = Number(hexToBigInt(nonceHex));
    const { type, delegate } = classify(code);
    // EOAs reveal their key with the first signed tx. 7702 accounts signed an authorization on-chain.
    const revealsKey = type === 'contract' ? null : type === 'eip7702' ? true : nonce > 0;
    let registry: RegistryView | undefined;
    try { registry = await scanRegistry(n, owner, opts); }
    catch (e) { registry = { deployed: false, address: n.registry ?? '', proofError: `registry lookup failed: ${(e as Error).message}` }; }
    return { ...base, ok: true, accountType: type, delegate, nonce, balanceWei: hexToBigInt(balHex).toString(), revealsKey, registry };
  } catch (e) {
    return { ...base, ok: false, error: (e as Error).message };
  }
}

export async function scanAddress(address: string, networks: Network[], opts: ScanOptions = {}): Promise<NetworkScan[]> {
  checksumAddress(address); // validate early
  return Promise.all(networks.map(n => scanNetwork(n, address, opts)));
}
