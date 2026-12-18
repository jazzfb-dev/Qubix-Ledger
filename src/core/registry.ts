// Registry client: calldata builders, eth_call decoders, event decoding, and a reference
// state machine that mirrors QubixLedgerRegistry.sol exactly (used for local demo + tests).

import { keccak256 } from '../crypto/keccak.ts';
import { fromHex, toHex } from '../crypto/bytes.ts';
import { AbiReader, checksumAddress, encodeCall, topic } from './abi.ts';
import { algorithmById } from './algorithms.ts';
import { bindingDigest } from './binding.ts';

export const STATUS = ['None', 'Active', 'Migrated', 'Revoked'] as const;
export type StatusName = (typeof STATUS)[number];
export const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';
export const MAX_PROOF_LENGTH = 8192;

export interface RegistryRecord {
  algorithm: number;
  status: StatusName;
  nonce: number;
  firstRegisteredAt: number;
  keyRegisteredAt: number;
  updatedAt: number;
  keyHash: string;
  migratedTo: string;
  verifier: string;
}

export const SIG = {
  registerKey: 'registerKey(uint8,bytes,bytes)',
  registerKeyVerified: 'registerKeyVerified(uint8,bytes,bytes,address)',
  markMigrated: 'markMigrated(address)',
  revoke: 'revoke()',
  getRecord: 'getRecord(address)',
  nextNonce: 'nextNonce(address)',
  KeyRegistered: 'KeyRegistered(address,uint8,bytes32,uint64,bytes32,address,bytes,bytes)',
  Migrated: 'Migrated(address,address)',
  Revoked: 'Revoked(address,bytes32)',
} as const;

// ---- calldata (sign and send with your own wallet; Qubix never handles ECDSA keys) ----
export const calldata = {
  registerKey: (algorithm: number, publicKey: Uint8Array, proof: Uint8Array) =>
    encodeCall(SIG.registerKey, [{ type: 'uint', value: algorithm }, { type: 'bytes', value: publicKey }, { type: 'bytes', value: proof }]),
  registerKeyVerified: (algorithm: number, publicKey: Uint8Array, proof: Uint8Array, verifier: string) =>
    encodeCall(SIG.registerKeyVerified, [{ type: 'uint', value: algorithm }, { type: 'bytes', value: publicKey }, { type: 'bytes', value: proof }, { type: 'address', value: verifier }]),
  markMigrated: (newAccount: string) => encodeCall(SIG.markMigrated, [{ type: 'address', value: newAccount }]),
  revoke: () => encodeCall(SIG.revoke, []),
  getRecord: (owner: string) => encodeCall(SIG.getRecord, [{ type: 'address', value: owner }]),
  nextNonce: (owner: string) => encodeCall(SIG.nextNonce, [{ type: 'address', value: owner }]),
};

export function decodeRecord(ret: string): RegistryRecord {
  const r = new AbiReader(ret);
  const status = Number(r.uint(1));
  if (status > 3) throw new Error('registry: bad status');
  return {
    algorithm: Number(r.uint(0)), status: STATUS[status], nonce: Number(r.uint(2)),
    firstRegisteredAt: Number(r.uint(3)), keyRegisteredAt: Number(r.uint(4)), updatedAt: Number(r.uint(5)), keyHash: toHex(r.bytes32(6)),
    migratedTo: r.address(7), verifier: r.address(8),
  };
}

export const KEY_REGISTERED_TOPIC = toHex(topic(SIG.KeyRegistered));

export interface KeyRegisteredEvent {
  owner: string; algorithm: number; keyHash: string; nonce: number; digest: string; verifier: string;
  publicKey: string; proof: string; blockNumber?: number; transactionHash?: string;
}

export function decodeKeyRegistered(log: { topics: string[]; data: string; blockNumber?: string; transactionHash?: string }): KeyRegisteredEvent {
  if (log.topics.length !== 4 || log.topics[0].toLowerCase() !== KEY_REGISTERED_TOPIC) throw new Error('not a KeyRegistered log');
  const owner = new AbiReader(log.topics[1]).address(0);
  const r = new AbiReader(log.data);
  return {
    owner, algorithm: Number(new AbiReader(log.topics[2]).uint(0)), keyHash: log.topics[3].toLowerCase(),
    nonce: Number(r.uint(0)), digest: toHex(r.bytes32(1)), verifier: r.address(2),
    publicKey: toHex(r.bytes(3)), proof: toHex(r.bytes(4)),
    blockNumber: log.blockNumber ? parseInt(log.blockNumber, 16) : undefined, transactionHash: log.transactionHash,
  };
}

// ---- reference model ----
export class RegistryError extends Error {
  readonly code: string;
  constructor(code: string) { super(code); this.code = code; }
}

/** Mirrors QubixLedgerRegistry.sol (same checks, same order, same outputs). */
export class RegistryModel {
  readonly address: string;
  readonly chainId: bigint;
  readonly records = new Map<string, RegistryRecord>();
  readonly events: KeyRegisteredEvent[] = [];

  constructor(address: string, chainId: number | bigint) {
    this.address = checksumAddress(address);
    this.chainId = BigInt(chainId);
  }

  getRecord(owner: string): RegistryRecord {
    return this.records.get(checksumAddress(owner)) ?? {
      algorithm: 0, status: 'None', nonce: 0, firstRegisteredAt: 0, keyRegisteredAt: 0, updatedAt: 0,
      keyHash: toHex(new Uint8Array(32)), migratedTo: ZERO_ADDRESS, verifier: ZERO_ADDRESS,
    };
  }

  registerKey(sender: string, algorithm: number, publicKey: Uint8Array, proof: Uint8Array, now: number,
    verifier?: { address: string; verify: (alg: number, pk: Uint8Array, digest: Uint8Array, proof: Uint8Array) => boolean }): KeyRegisteredEvent {
    const owner = checksumAddress(sender);
    const alg = algorithmById(algorithm);
    if (!alg) throw new RegistryError('UnknownAlgorithm');
    if (publicKey.length !== alg.publicKeyBytes) throw new RegistryError('BadPublicKeyLength');
    if (proof.length === 0 || proof.length > MAX_PROOF_LENGTH) throw new RegistryError('BadProofLength');
    const r = this.getRecord(owner);
    const keyHash = keccak256(publicKey);
    const digest = bindingDigest({ owner, chainId: this.chainId, registry: this.address, algorithm, keyHash, nonce: r.nonce });
    if (verifier && checksumAddress(verifier.address) === ZERO_ADDRESS) throw new RegistryError('ZeroVerifier');
    if (verifier && !verifier.verify(algorithm, publicKey, digest, proof)) throw new RegistryError('ProofRejected');
    const next: RegistryRecord = {
      algorithm, status: 'Active', nonce: r.nonce + 1,
      firstRegisteredAt: r.firstRegisteredAt === 0 ? now : r.firstRegisteredAt, keyRegisteredAt: now, updatedAt: now,
      keyHash: toHex(keyHash), migratedTo: ZERO_ADDRESS, verifier: verifier ? checksumAddress(verifier.address) : ZERO_ADDRESS,
    };
    this.records.set(owner, next);
    const ev: KeyRegisteredEvent = { owner, algorithm, keyHash: toHex(keyHash), nonce: r.nonce, digest: toHex(digest), verifier: next.verifier, publicKey: toHex(publicKey), proof: toHex(proof) };
    this.events.push(ev);
    return ev;
  }

  markMigrated(sender: string, newAccount: string, now: number): void {
    const owner = checksumAddress(sender);
    const r = this.getRecord(owner);
    if (r.status !== 'Active') throw new RegistryError('NotActive');
    const target = checksumAddress(newAccount);
    if (target === ZERO_ADDRESS || target === owner) throw new RegistryError('BadMigrationTarget');
    this.records.set(owner, { ...r, status: 'Migrated', migratedTo: target, updatedAt: now });
  }

  revoke(sender: string, now: number): void {
    const owner = checksumAddress(sender);
    const r = this.getRecord(owner);
    if (r.status !== 'Active' && r.status !== 'Migrated') throw new RegistryError('NothingToRevoke');
    this.records.set(owner, { ...r, status: 'Revoked', updatedAt: now });
  }

  latestEvent(owner: string): KeyRegisteredEvent | undefined {
    const o = checksumAddress(owner);
    for (let i = this.events.length - 1; i >= 0; i--) if (this.events[i].owner === o) return this.events[i];
    return undefined;
  }
}

/** ABI-encode a record as getRecord() would return it (used by the local mock chain). */
export function encodeRecordReturn(r: RegistryRecord): string {
  // static tuple => 9 head words
  return '0x' + encodeCall('x()', [
    { type: 'uint', value: r.algorithm }, { type: 'uint', value: STATUS.indexOf(r.status) }, { type: 'uint', value: r.nonce },
    { type: 'uint', value: r.firstRegisteredAt }, { type: 'uint', value: r.keyRegisteredAt }, { type: 'uint', value: r.updatedAt }, { type: 'bytes32', value: fromHex(r.keyHash) },
    { type: 'address', value: r.migratedTo }, { type: 'address', value: r.verifier },
  ]).slice(10);
}
