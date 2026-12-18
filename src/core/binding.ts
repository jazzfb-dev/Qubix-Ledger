// Key binding: an EIP-712 digest over (owner, algorithm, keyHash, nonce), signed by the PQ key.
// The registry contract computes the identical digest on-chain (bindingDigest), so any future
// on-chain verifier (precompile such as EIP-8051/8355, or a Solidity verifier) checks the same bytes.

import { keccak256 } from '../crypto/keccak.ts';
import { concat, utf8, toHex, fromHex } from '../crypto/bytes.ts';
import { abiEncode, checksumAddress } from './abi.ts';
import { algorithmById, type Algorithm } from './algorithms.ts';
import * as mldsa from '../crypto/mldsa.ts';

export const DOMAIN_NAME = 'Qubix Ledger';
export const DOMAIN_VERSION = '1';
export const BINDING_CONTEXT = utf8('QUBIX-LEDGER/BIND/v1'); // ML-DSA context string (domain separation)
export const DOMAIN_TYPEHASH = keccak256(utf8('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'));
export const BINDING_TYPEHASH = keccak256(utf8('QubixBinding(address owner,uint8 algorithm,bytes32 keyHash,uint64 nonce)'));

export interface BindingInput {
  owner: string;
  chainId: number | bigint;
  registry: string;
  algorithm: number;
  publicKey: Uint8Array;
  nonce: number | bigint;
}

export function domainSeparator(chainId: number | bigint, registry: string): Uint8Array {
  return keccak256(abiEncode([
    { type: 'bytes32', value: DOMAIN_TYPEHASH },
    { type: 'bytes32', value: keccak256(utf8(DOMAIN_NAME)) },
    { type: 'bytes32', value: keccak256(utf8(DOMAIN_VERSION)) },
    { type: 'uint', value: BigInt(chainId) },
    { type: 'address', value: registry },
  ]));
}

export function bindingDigest(b: Omit<BindingInput, 'publicKey'> & { keyHash: Uint8Array }): Uint8Array {
  const nonce = BigInt(b.nonce);
  if (nonce < 0n || nonce >= 1n << 64n) throw new Error('nonce out of range');
  if (!Number.isInteger(b.algorithm) || b.algorithm < 0 || b.algorithm > 255) throw new Error('algorithm out of range');
  const structHash = keccak256(abiEncode([
    { type: 'bytes32', value: BINDING_TYPEHASH },
    { type: 'address', value: b.owner },
    { type: 'uint', value: b.algorithm },
    { type: 'bytes32', value: b.keyHash },
    { type: 'uint', value: nonce },
  ]));
  return keccak256(concat(new Uint8Array([0x19, 0x01]), domainSeparator(b.chainId, b.registry), structHash));
}

function requireAlg(id: number): Algorithm {
  const a = algorithmById(id);
  if (!a) throw new Error(`unknown algorithm id ${id}`);
  return a;
}

export interface BindingProof {
  owner: string;
  chainId: string;
  registry: string;
  algorithm: number;
  algorithmName: string;
  nonce: string;
  publicKey: string;
  keyHash: string;
  digest: string;
  proof: string;
}

/** Create a binding proof with an ML-DSA secret key. Runs locally; the secret key never leaves the caller. */
export function createBinding(b: BindingInput, secretKey: Uint8Array): BindingProof {
  const alg = requireAlg(b.algorithm);
  if (!alg.mldsa) throw new Error(`${alg.name}: signing not supported in this build`);
  if (b.publicKey.length !== alg.publicKeyBytes) throw new Error(`${alg.name}: public key must be ${alg.publicKeyBytes} bytes`);
  const keyHash = keccak256(b.publicKey);
  const digest = bindingDigest({ ...b, keyHash });
  const proof = mldsa.sign(alg.mldsa, secretKey, digest, BINDING_CONTEXT);
  // Self-check: never hand out a proof that does not verify (e.g. secret key / public key mismatch).
  if (!mldsa.verify(alg.mldsa, b.publicKey, digest, proof, BINDING_CONTEXT)) throw new Error('secret key does not match public key');
  return {
    owner: checksumAddress(b.owner), chainId: BigInt(b.chainId).toString(), registry: checksumAddress(b.registry),
    algorithm: alg.id, algorithmName: alg.name, nonce: BigInt(b.nonce).toString(),
    publicKey: toHex(b.publicKey), keyHash: toHex(keyHash), digest: toHex(digest), proof: toHex(proof),
  };
}

export type VerifyResult =
  | { valid: true; algorithm: string; keyHash: string; digest: string }
  | { valid: false; reason: string; unsupported?: boolean; algorithm?: string; keyHash?: string; digest?: string };

/** Verify a binding proof. Returns a reason instead of throwing for any malformed input. */
export function verifyBinding(p: { owner: string; chainId: string | number | bigint; registry: string; algorithm: number; nonce: string | number | bigint; publicKey: string; proof: string; keyHash?: string }): VerifyResult {
  let pk: Uint8Array, proof: Uint8Array, alg: Algorithm;
  try {
    alg = requireAlg(Number(p.algorithm));
    pk = fromHex(p.publicKey);
    proof = fromHex(p.proof);
    checksumAddress(p.owner); checksumAddress(p.registry);
  } catch (e) {
    return { valid: false, reason: (e as Error).message };
  }
  if (pk.length !== alg.publicKeyBytes) return { valid: false, reason: `public key must be ${alg.publicKeyBytes} bytes for ${alg.name}`, algorithm: alg.name };
  const keyHash = keccak256(pk);
  if (p.keyHash !== undefined && (typeof p.keyHash !== 'string' || p.keyHash.toLowerCase() !== toHex(keyHash))) return { valid: false, reason: 'keyHash does not match public key', algorithm: alg.name };
  let digest: Uint8Array;
  try { digest = bindingDigest({ owner: p.owner, chainId: BigInt(p.chainId), registry: p.registry, algorithm: alg.id, keyHash, nonce: BigInt(p.nonce) }); }
  catch (e) { return { valid: false, reason: (e as Error).message, algorithm: alg.name }; }
  const base = { algorithm: alg.name, keyHash: toHex(keyHash), digest: toHex(digest) };
  if (!alg.mldsa) return { valid: false, unsupported: true, reason: `${alg.name} verification not supported in this build`, ...base };
  const ok = mldsa.verify(alg.mldsa, pk, digest, proof, BINDING_CONTEXT);
  return ok ? { valid: true, ...base } : { valid: false, reason: 'signature does not verify', ...base };
}
