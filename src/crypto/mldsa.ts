// ML-DSA (FIPS 204) — key generation, signing and verification for ML-DSA-44/65/87.
// Zero-dependency TypeScript. Cross-checked against OpenSSL 3.5 (via Python `cryptography`) in tests.
// NOTE: not constant-time. Suitable for verification and for local key handling in this MVP;
// production signing should use an audited, side-channel-hardened implementation or a hardware wallet.

import { shake128, shake256 } from './keccak.ts';
import { concat, equalBytes } from './bytes.ts';
import { randomBytes } from 'node:crypto';

const Q = 8380417;
const N = 256;
const D = 13;

export interface MLDSAParams {
  name: 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';
  k: number; l: number; eta: number; tau: number; beta: number;
  gamma1: number; gamma2: number; omega: number; lambda: number;
  publicKeyBytes: number; secretKeyBytes: number; signatureBytes: number;
}

const bitlen = (x: number): number => (x === 0 ? 0 : Math.floor(Math.log2(x)) + 1);

function mk(name: MLDSAParams['name'], k: number, l: number, eta: number, tau: number, gamma1: number, gamma2: number, omega: number, lambda: number): MLDSAParams {
  const etaBits = bitlen(2 * eta);
  const zBits = 1 + bitlen(gamma1 - 1);
  return {
    name, k, l, eta, tau, beta: tau * eta, gamma1, gamma2, omega, lambda,
    publicKeyBytes: 32 + 32 * k * 10,
    secretKeyBytes: 128 + 32 * (k + l) * etaBits + 32 * k * D,
    signatureBytes: lambda / 4 + 32 * l * zBits + omega + k,
  };
}

export const ML_DSA_44 = mk('ML-DSA-44', 4, 4, 2, 39, 1 << 17, (Q - 1) / 88, 80, 128);
export const ML_DSA_65 = mk('ML-DSA-65', 6, 5, 4, 49, 1 << 19, (Q - 1) / 32, 55, 192);
export const ML_DSA_87 = mk('ML-DSA-87', 8, 7, 2, 60, 1 << 19, (Q - 1) / 32, 75, 256);

// ---------- arithmetic ----------
const mod = (a: number): number => { const r = a % Q; return r < 0 ? r + Q : r; };
const mulq = (a: number, b: number): number => mod(a * b); // a,b < 2^23 -> product < 2^46, exact in float64
/** r mod± alpha, in (-alpha/2, alpha/2] for even alpha. */
const modPM = (r: number, alpha: number): number => {
  let x = r % alpha; if (x < 0) x += alpha;
  if (x > alpha >> 1) x -= alpha;
  return x;
};
const centered = (a: number): number => { const x = mod(a); return x > (Q - 1) / 2 ? x - Q : x; };

const ZETAS = (() => {
  const z = new Int32Array(256);
  const brv8 = (k: number) => { let r = 0; for (let i = 0; i < 8; i++) r |= ((k >> i) & 1) << (7 - i); return r; };
  for (let k = 0; k < 256; k++) {
    // 1753^brv8(k) mod q
    let e = brv8(k), base = 1753, acc = 1;
    while (e > 0) { if (e & 1) acc = mulq(acc, base); base = mulq(base, base); e >>= 1; }
    z[k] = acc;
  }
  return z;
})();

type Poly = Int32Array; // coefficients in [0, q)
const newPoly = (): Poly => new Int32Array(N);

function ntt(a: Poly): Poly {
  const w = Int32Array.from(a);
  let m = 0;
  for (let len = 128; len >= 1; len >>= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const z = ZETAS[++m];
      for (let j = start; j < start + len; j++) {
        const t = mulq(z, w[j + len]);
        w[j + len] = mod(w[j] - t);
        w[j] = mod(w[j] + t);
      }
    }
  }
  return w;
}

function invNtt(a: Poly): Poly {
  const w = Int32Array.from(a);
  let m = 256;
  for (let len = 1; len < N; len <<= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const z = Q - ZETAS[--m];
      for (let j = start; j < start + len; j++) {
        const t = w[j];
        w[j] = mod(t + w[j + len]);
        w[j + len] = mulq(z, mod(t - w[j + len]));
      }
    }
  }
  const f = 8347681; // 256^-1 mod q
  for (let j = 0; j < N; j++) w[j] = mulq(f, w[j]);
  return w;
}

const pointwise = (a: Poly, b: Poly): Poly => { const r = newPoly(); for (let i = 0; i < N; i++) r[i] = mulq(a[i], b[i]); return r; };
const addP = (a: Poly, b: Poly): Poly => { const r = newPoly(); for (let i = 0; i < N; i++) r[i] = mod(a[i] + b[i]); return r; };
const subP = (a: Poly, b: Poly): Poly => { const r = newPoly(); for (let i = 0; i < N; i++) r[i] = mod(a[i] - b[i]); return r; };
const infNorm = (vec: Poly[]): number => { let m = 0; for (const p of vec) for (let i = 0; i < N; i++) { const a = Math.abs(centered(p[i])); if (a > m) m = a; } return m; };

/** Â · v̂ for a k×l matrix of NTT polys and a length-l NTT vector. */
function matVec(A: Poly[][], v: Poly[]): Poly[] {
  return A.map(row => {
    let acc = newPoly();
    for (let j = 0; j < row.length; j++) acc = addP(acc, pointwise(row[j], v[j]));
    return acc;
  });
}

// ---------- bit packing (little-endian bit order, FIPS 204 §7.1) ----------
function packBits(vals: ArrayLike<number>, bits: number): Uint8Array {
  const out = new Uint8Array((vals.length * bits) / 8);
  let acc = 0, accBits = 0, o = 0;
  for (let i = 0; i < vals.length; i++) {
    acc += vals[i] * 2 ** accBits; // avoid 32-bit overflow for 20-bit values
    accBits += bits;
    while (accBits >= 8) { out[o++] = acc % 256; acc = Math.floor(acc / 256); accBits -= 8; }
  }
  return out;
}
function unpackBits(bytes: Uint8Array, count: number, bits: number): number[] {
  const out: number[] = new Array(count);
  let acc = 0, accBits = 0, idx = 0;
  const maskDiv = 2 ** bits;
  for (let i = 0; i < count; i++) {
    while (accBits < bits) { acc += bytes[idx++] * 2 ** accBits; accBits += 8; }
    out[i] = acc % maskDiv; acc = Math.floor(acc / maskDiv); accBits -= bits;
  }
  return out;
}
/** SimpleBitPack: coefficients in [0, b]. */
const simplePack = (p: Poly, b: number): Uint8Array => packBits(p, bitlen(b));
/** BitPack: coefficients in [-a, b] stored as b - w. */
const bitPack = (p: Poly, a: number, b: number): Uint8Array => {
  const v = new Array<number>(N); for (let i = 0; i < N; i++) v[i] = b - centered(p[i]);
  return packBits(v, bitlen(a + b));
};
const bitUnpack = (bytes: Uint8Array, a: number, b: number): Poly => {
  const v = unpackBits(bytes, N, bitlen(a + b)); const p = newPoly();
  for (let i = 0; i < N; i++) p[i] = mod(b - v[i]);
  return p;
};

// ---------- sampling ----------
function rejNttPoly(seed: Uint8Array): Poly {
  const xof = shake128(seed); const a = newPoly();
  let j = 0;
  while (j < N) {
    const b = xof.read(3);
    const z = ((b[2] & 0x7f) << 16) | (b[1] << 8) | b[0];
    if (z < Q) a[j++] = z;
  }
  return a;
}
function coeffFromHalfByte(b: number, eta: number): number | null {
  if (eta === 2 && b < 15) return 2 - (b % 5);
  if (eta === 4 && b < 9) return 4 - b;
  return null;
}
function rejBoundedPoly(seed: Uint8Array, eta: number): Poly {
  const xof = shake256(seed); const a = newPoly();
  let j = 0;
  while (j < N) {
    const z = xof.read(1)[0];
    const z0 = coeffFromHalfByte(z & 15, eta);
    const z1 = coeffFromHalfByte(z >> 4, eta);
    if (z0 !== null) a[j++] = mod(z0);
    if (z1 !== null && j < N) a[j++] = mod(z1);
  }
  return a;
}
function expandA(rho: Uint8Array, P: MLDSAParams): Poly[][] {
  const A: Poly[][] = [];
  for (let r = 0; r < P.k; r++) {
    const row: Poly[] = [];
    for (let s = 0; s < P.l; s++) row.push(rejNttPoly(concat(rho, new Uint8Array([s, r]))));
    A.push(row);
  }
  return A;
}
function expandS(rhoP: Uint8Array, P: MLDSAParams): { s1: Poly[]; s2: Poly[] } {
  const s1: Poly[] = [], s2: Poly[] = [];
  for (let r = 0; r < P.l; r++) s1.push(rejBoundedPoly(concat(rhoP, new Uint8Array([r & 0xff, r >> 8])), P.eta));
  for (let r = 0; r < P.k; r++) { const x = r + P.l; s2.push(rejBoundedPoly(concat(rhoP, new Uint8Array([x & 0xff, x >> 8])), P.eta)); }
  return { s1, s2 };
}
function expandMask(rhoPP: Uint8Array, kappa: number, P: MLDSAParams): Poly[] {
  const c = 1 + bitlen(P.gamma1 - 1);
  const y: Poly[] = [];
  for (let r = 0; r < P.l; r++) {
    const x = kappa + r;
    const v = shake256(rhoPP, new Uint8Array([x & 0xff, (x >> 8) & 0xff])).read(32 * c);
    y.push(bitUnpack(v, P.gamma1 - 1, P.gamma1));
  }
  return y;
}
function sampleInBall(rho: Uint8Array, tau: number): Poly {
  const xof = shake256(rho);
  const s = xof.read(8);
  const c = newPoly();
  for (let i = N - tau; i < N; i++) {
    let j: number;
    do { j = xof.read(1)[0]; } while (j > i);
    c[i] = c[j];
    const bitIdx = i + tau - N;
    const neg = (s[bitIdx >> 3] >> (bitIdx & 7)) & 1;
    c[j] = neg ? Q - 1 : 1;
  }
  return c;
}

// ---------- rounding ----------
function power2Round(r: number): [number, number] {
  const rp = mod(r); const r0 = modPM(rp, 1 << D);
  return [(rp - r0) >> D, r0];
}
function decompose(r: number, gamma2: number): [number, number] {
  const rp = mod(r); let r0 = modPM(rp, 2 * gamma2);
  let r1: number;
  if (rp - r0 === Q - 1) { r1 = 0; r0 = r0 - 1; } else r1 = (rp - r0) / (2 * gamma2);
  return [r1, r0];
}
const highBits = (r: number, g2: number) => decompose(r, g2)[0];
const lowBits = (r: number, g2: number) => decompose(r, g2)[1];
const makeHint = (z: number, r: number, g2: number): number => (highBits(r, g2) !== highBits(r + z, g2) ? 1 : 0);
function useHint(h: number, r: number, g2: number): number {
  const m = (Q - 1) / (2 * g2);
  const [r1, r0] = decompose(r, g2);
  if (h === 1 && r0 > 0) return (r1 + 1) % m;
  if (h === 1 && r0 <= 0) return (r1 - 1 + m) % m;
  return r1;
}

// ---------- encodings ----------
function pkEncode(rho: Uint8Array, t1: Poly[]): Uint8Array { return concat(rho, ...t1.map(p => simplePack(p, 1023))); }
function pkDecode(pk: Uint8Array, P: MLDSAParams): { rho: Uint8Array; t1: Poly[] } {
  const rho = pk.slice(0, 32); const t1: Poly[] = [];
  for (let i = 0; i < P.k; i++) { const v = unpackBits(pk.subarray(32 + 320 * i, 32 + 320 * (i + 1)), N, 10); t1.push(Int32Array.from(v)); }
  return { rho, t1 };
}
function skEncode(rho: Uint8Array, K: Uint8Array, tr: Uint8Array, s1: Poly[], s2: Poly[], t0: Poly[], P: MLDSAParams): Uint8Array {
  const parts = [rho, K, tr];
  for (const p of s1) parts.push(bitPack(p, P.eta, P.eta));
  for (const p of s2) parts.push(bitPack(p, P.eta, P.eta));
  for (const p of t0) parts.push(bitPack(p, (1 << (D - 1)) - 1, 1 << (D - 1)));
  return concat(...parts);
}
function skDecode(sk: Uint8Array, P: MLDSAParams) {
  const rho = sk.slice(0, 32), K = sk.slice(32, 64), tr = sk.slice(64, 128);
  const eb = 32 * bitlen(2 * P.eta); let o = 128;
  const s1: Poly[] = [], s2: Poly[] = [], t0: Poly[] = [];
  for (let i = 0; i < P.l; i++) { s1.push(bitUnpack(sk.subarray(o, o + eb), P.eta, P.eta)); o += eb; }
  for (let i = 0; i < P.k; i++) { s2.push(bitUnpack(sk.subarray(o, o + eb), P.eta, P.eta)); o += eb; }
  for (let i = 0; i < P.k; i++) { t0.push(bitUnpack(sk.subarray(o, o + 32 * D), (1 << (D - 1)) - 1, 1 << (D - 1))); o += 32 * D; }
  return { rho, K, tr, s1, s2, t0 };
}
function w1Encode(w1: Poly[], P: MLDSAParams): Uint8Array {
  const maxV = (Q - 1) / (2 * P.gamma2) - 1;
  return concat(...w1.map(p => simplePack(p, maxV)));
}
function hintPack(h: Poly[], P: MLDSAParams): Uint8Array {
  const y = new Uint8Array(P.omega + P.k); let idx = 0;
  for (let i = 0; i < P.k; i++) {
    for (let j = 0; j < N; j++) if (h[i][j] !== 0) y[idx++] = j;
    y[P.omega + i] = idx;
  }
  return y;
}
function hintUnpack(y: Uint8Array, P: MLDSAParams): Poly[] | null {
  const h: Poly[] = []; let idx = 0;
  for (let i = 0; i < P.k; i++) {
    const p = newPoly();
    const end = y[P.omega + i];
    if (end < idx || end > P.omega) return null;
    const first = idx;
    while (idx < end) {
      if (idx > first && y[idx - 1] >= y[idx]) return null;
      p[y[idx]] = 1; idx++;
    }
    h.push(p);
  }
  for (let i = idx; i < P.omega; i++) if (y[i] !== 0) return null;
  return h;
}
function sigEncode(ct: Uint8Array, z: Poly[], h: Poly[], P: MLDSAParams): Uint8Array {
  return concat(ct, ...z.map(p => bitPack(p, P.gamma1 - 1, P.gamma1)), hintPack(h, P));
}
function sigDecode(sig: Uint8Array, P: MLDSAParams) {
  const cl = P.lambda / 4; const ct = sig.slice(0, cl);
  const zb = 32 * (1 + bitlen(P.gamma1 - 1)); let o = cl;
  const z: Poly[] = [];
  for (let i = 0; i < P.l; i++) { z.push(bitUnpack(sig.subarray(o, o + zb), P.gamma1 - 1, P.gamma1)); o += zb; }
  const h = hintUnpack(sig.subarray(o, o + P.omega + P.k), P);
  return { ct, z, h };
}

// ---------- internal algorithms ----------
function keyGenInternal(xi: Uint8Array, P: MLDSAParams): { publicKey: Uint8Array; secretKey: Uint8Array } {
  const H = shake256(xi, new Uint8Array([P.k, P.l])).read(128);
  const rho = H.slice(0, 32), rhoP = H.slice(32, 96), K = H.slice(96, 128);
  const A = expandA(rho, P);
  const { s1, s2 } = expandS(rhoP, P);
  const As1 = matVec(A, s1.map(ntt)).map(invNtt);
  const t = As1.map((p, i) => addP(p, s2[i]));
  const t1: Poly[] = [], t0: Poly[] = [];
  for (const p of t) {
    const a = newPoly(), b = newPoly();
    for (let i = 0; i < N; i++) { const [x1, x0] = power2Round(p[i]); a[i] = x1; b[i] = mod(x0); }
    t1.push(a); t0.push(b);
  }
  const publicKey = pkEncode(rho, t1);
  const tr = shake256(publicKey).read(64);
  return { publicKey, secretKey: skEncode(rho, K, tr, s1, s2, t0, P) };
}

function signInternal(sk: Uint8Array, mPrime: Uint8Array, rnd: Uint8Array, P: MLDSAParams): Uint8Array {
  const { rho, K, tr, s1, s2, t0 } = skDecode(sk, P);
  const s1h = s1.map(ntt), s2h = s2.map(ntt), t0h = t0.map(ntt);
  const A = expandA(rho, P);
  const mu = shake256(tr, mPrime).read(64);
  const rhoPP = shake256(K, rnd, mu).read(64);
  for (let kappa = 0; kappa < 0xffff; kappa += P.l) {
    const y = expandMask(rhoPP, kappa, P);
    const w = matVec(A, y.map(ntt)).map(invNtt);
    const w1 = w.map(p => { const r = newPoly(); for (let i = 0; i < N; i++) r[i] = highBits(p[i], P.gamma2); return r; });
    const ct = shake256(mu, w1Encode(w1, P)).read(P.lambda / 4);
    const ch = ntt(sampleInBall(ct, P.tau));
    const cs1 = s1h.map(p => invNtt(pointwise(ch, p)));
    const cs2 = s2h.map(p => invNtt(pointwise(ch, p)));
    const z = y.map((p, i) => addP(p, cs1[i]));
    const wMinusCs2 = w.map((p, i) => subP(p, cs2[i]));
    const r0 = wMinusCs2.map(p => { const r = newPoly(); for (let i = 0; i < N; i++) r[i] = mod(lowBits(p[i], P.gamma2)); return r; });
    if (infNorm(z) >= P.gamma1 - P.beta || infNorm(r0) >= P.gamma2 - P.beta) continue;
    const ct0 = t0h.map(p => invNtt(pointwise(ch, p)));
    if (infNorm(ct0) >= P.gamma2) continue;
    let ones = 0;
    const h = ct0.map((p, i) => {
      const hp = newPoly();
      for (let j = 0; j < N; j++) {
        hp[j] = makeHint(mod(-p[j]), mod(wMinusCs2[i][j] + p[j]), P.gamma2);
        ones += hp[j];
      }
      return hp;
    });
    if (ones > P.omega) continue;
    return sigEncode(ct, z, h, P);
  }
  throw new Error('ML-DSA: signing failed to converge');
}

function verifyInternal(pk: Uint8Array, mPrime: Uint8Array, sig: Uint8Array, P: MLDSAParams): boolean {
  const { rho, t1 } = pkDecode(pk, P);
  const { ct, z, h } = sigDecode(sig, P);
  if (h === null) return false;
  if (infNorm(z) >= P.gamma1 - P.beta) return false;
  const A = expandA(rho, P);
  const tr = shake256(pk).read(64);
  const mu = shake256(tr, mPrime).read(64);
  const ch = ntt(sampleInBall(ct, P.tau));
  const Az = matVec(A, z.map(ntt));
  const wApprox = Az.map((p, i) => {
    const t1d = newPoly(); for (let j = 0; j < N; j++) t1d[j] = mulq(t1[i][j], 1 << D);
    return invNtt(subP(p, pointwise(ch, ntt(t1d))));
  });
  const w1 = wApprox.map((p, i) => { const r = newPoly(); for (let j = 0; j < N; j++) r[j] = useHint(h[i][j], p[j], P.gamma2); return r; });
  const ct2 = shake256(mu, w1Encode(w1, P)).read(P.lambda / 4);
  return equalBytes(ct, ct2);
}

// ---------- public API (FIPS 204 Algorithms 1–3, pure ML-DSA with context) ----------
function formatMessage(msg: Uint8Array, ctx: Uint8Array): Uint8Array {
  if (ctx.length > 255) throw new Error('ML-DSA: context longer than 255 bytes');
  return concat(new Uint8Array([0, ctx.length]), ctx, msg);
}

export function keygen(P: MLDSAParams, seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array; seed: Uint8Array } {
  const xi = seed ?? new Uint8Array(randomBytes(32));
  if (xi.length !== 32) throw new Error('ML-DSA: seed must be 32 bytes');
  return { ...keyGenInternal(xi, P), seed: xi };
}

export function sign(P: MLDSAParams, secretKey: Uint8Array, msg: Uint8Array, ctx: Uint8Array = new Uint8Array(), opts: { deterministic?: boolean } = {}): Uint8Array {
  if (secretKey.length !== P.secretKeyBytes) throw new Error(`${P.name}: bad secret key length`);
  const rnd = opts.deterministic ? new Uint8Array(32) : new Uint8Array(randomBytes(32));
  return signInternal(secretKey, formatMessage(msg, ctx), rnd, P);
}

export function verify(P: MLDSAParams, publicKey: Uint8Array, msg: Uint8Array, sig: Uint8Array, ctx: Uint8Array = new Uint8Array()): boolean {
  if (publicKey.length !== P.publicKeyBytes || sig.length !== P.signatureBytes || ctx.length > 255) return false;
  try { return verifyInternal(publicKey, formatMessage(msg, ctx), sig, P); } catch { return false; }
}
