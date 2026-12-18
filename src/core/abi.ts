// Minimal Solidity ABI encoding/decoding for the registry's interface, plus EIP-55 addresses.

import { keccak256 } from '../crypto/keccak.ts';
import { concat, fromHex, toHex, utf8, word, wordToBigInt } from '../crypto/bytes.ts';

export type AbiValue =
  | { type: 'address'; value: string }
  | { type: 'uint'; value: bigint | number }
  | { type: 'bytes32'; value: Uint8Array }
  | { type: 'bytes'; value: Uint8Array };

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

export function isAddress(a: unknown): a is string {
  return typeof a === 'string' && ADDRESS_RE.test(a);
}

/** EIP-55 checksum. Throws on malformed input or a mixed-case address with a bad checksum. */
export function checksumAddress(a: string): string {
  if (!isAddress(a)) throw new Error(`invalid address: ${String(a).slice(0, 60)}`);
  const body = a.slice(2);
  const lower = body.toLowerCase();
  const hash = toHex(keccak256(utf8(lower)), false);
  let out = '0x';
  for (let i = 0; i < 40; i++) out += parseInt(hash[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  const mixed = body !== lower && body !== body.toUpperCase();
  if (mixed && out.slice(2) !== body) throw new Error('invalid address checksum');
  return out;
}

export const selector = (signature: string): Uint8Array => keccak256(utf8(signature)).slice(0, 4);
export const topic = (signature: string): Uint8Array => keccak256(utf8(signature));

function encodeStatic(v: AbiValue): Uint8Array {
  switch (v.type) {
    case 'address': return word(BigInt(checksumAddress(v.value)));
    case 'uint': return word(BigInt(v.value));
    case 'bytes32': if (v.value.length !== 32) throw new Error('bytes32: length'); return v.value;
    default: throw new Error('not static');
  }
}

/** abi.encode(values...) */
export function abiEncode(values: AbiValue[]): Uint8Array {
  const heads: Uint8Array[] = [];
  const tails: Uint8Array[] = [];
  let tailOffset = 32 * values.length;
  for (const v of values) {
    if (v.type === 'bytes') {
      heads.push(word(BigInt(tailOffset)));
      const padded = new Uint8Array(Math.ceil(v.value.length / 32) * 32);
      padded.set(v.value);
      const t = concat(word(BigInt(v.value.length)), padded);
      tails.push(t);
      tailOffset += t.length;
    } else heads.push(encodeStatic(v));
  }
  return concat(...heads, ...tails);
}

export const encodeCall = (signature: string, values: AbiValue[]): string =>
  toHex(concat(selector(signature), abiEncode(values)));

// ---- decoding ----
export class AbiReader {
  private readonly data: Uint8Array;
  constructor(data: Uint8Array | string) { this.data = typeof data === 'string' ? fromHex(data) : data; }
  word(i: number): Uint8Array {
    if (32 * (i + 1) > this.data.length) throw new Error('abi: out of bounds');
    return this.data.slice(32 * i, 32 * (i + 1));
  }
  uint(i: number): bigint { return wordToBigInt(this.word(i)); }
  address(i: number): string {
    const w = this.word(i);
    if (w.slice(0, 12).some(b => b !== 0)) throw new Error('abi: dirty address');
    return checksumAddress(toHex(w.slice(12)));
  }
  bytes32(i: number): Uint8Array { return this.word(i); }
  bytes(i: number): Uint8Array {
    const off = Number(this.uint(i));
    if (off % 32 !== 0 || off + 32 > this.data.length) throw new Error('abi: bad offset');
    const len = Number(wordToBigInt(this.data.slice(off, off + 32)));
    if (off + 32 + len > this.data.length) throw new Error('abi: bad length');
    return this.data.slice(off + 32, off + 32 + len);
  }
}
