// Keccak-f[1600] sponge: keccak256 (Ethereum), SHA3-256 (for self-test), SHAKE128/256 XOFs (ML-DSA).
// Zero-dependency, 32-bit lane halves. Verified against Node's built-in sha3/shake in tests.

const ROUNDS = 24;
const RC_LO = new Uint32Array(ROUNDS);
const RC_HI = new Uint32Array(ROUNDS);
// rotation offsets r[x + 5y]
const ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];

(() => {
  // Round constants via the LFSR from the Keccak reference.
  let R = 1;
  for (let round = 0; round < ROUNDS; round++) {
    let lo = 0, hi = 0;
    for (let j = 0; j < 7; j++) {
      R = ((R << 1) ^ ((R >> 7) * 0x71)) & 0xff;
      if (R & 2) {
        const bit = (1 << j) - 1; // bit position 2^j - 1
        if (bit < 32) lo ^= 1 << bit; else hi ^= 1 << (bit - 32);
      }
    }
    RC_LO[round] = lo >>> 0;
    RC_HI[round] = hi >>> 0;
  }
})();

function keccakF(lo: Uint32Array, hi: Uint32Array): void {
  const cLo = new Uint32Array(5), cHi = new Uint32Array(5);
  const bLo = new Uint32Array(25), bHi = new Uint32Array(25);
  for (let round = 0; round < ROUNDS; round++) {
    // theta
    for (let x = 0; x < 5; x++) {
      cLo[x] = lo[x] ^ lo[x + 5] ^ lo[x + 10] ^ lo[x + 15] ^ lo[x + 20];
      cHi[x] = hi[x] ^ hi[x + 5] ^ hi[x + 10] ^ hi[x + 15] ^ hi[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      const pLo = cLo[(x + 4) % 5], pHi = cHi[(x + 4) % 5];
      const nLo = cLo[(x + 1) % 5], nHi = cHi[(x + 1) % 5];
      // rotl64(n, 1)
      const rLo = (nLo << 1) | (nHi >>> 31);
      const rHi = (nHi << 1) | (nLo >>> 31);
      const dLo = pLo ^ rLo, dHi = pHi ^ rHi;
      for (let y = 0; y < 25; y += 5) { lo[x + y] ^= dLo; hi[x + y] ^= dHi; }
    }
    // rho + pi: B[y, 2x+3y] = rotl(A[x,y], r[x,y])
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        const i = x + 5 * y;
        const n = ROT[i];
        let rl = lo[i], rh = hi[i];
        if (n !== 0) {
          if (n < 32) {
            const nl = (rl << n) | (rh >>> (32 - n));
            const nh = (rh << n) | (rl >>> (32 - n));
            rl = nl; rh = nh;
          } else if (n === 32) {
            const t = rl; rl = rh; rh = t;
          } else {
            const m = n - 32;
            const nl = (rh << m) | (rl >>> (32 - m));
            const nh = (rl << m) | (rh >>> (32 - m));
            rl = nl; rh = nh;
          }
        }
        const j = y + 5 * ((2 * x + 3 * y) % 5);
        bLo[j] = rl; bHi[j] = rh;
      }
    }
    // chi
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x++) {
        lo[x + y] = bLo[x + y] ^ (~bLo[((x + 1) % 5) + y] & bLo[((x + 2) % 5) + y]);
        hi[x + y] = bHi[x + y] ^ (~bHi[((x + 1) % 5) + y] & bHi[((x + 2) % 5) + y]);
      }
    }
    // iota
    lo[0] ^= RC_LO[round];
    hi[0] ^= RC_HI[round];
  }
}

export class Sponge {
  private lo = new Uint32Array(25);
  private hi = new Uint32Array(25);
  private pos = 0;
  private squeezing = false;
  private readonly rate: number;
  private readonly ds: number;

  constructor(rate: number, ds: number) {
    this.rate = rate;
    this.ds = ds;
  }

  private xorByte(i: number, b: number): void {
    const lane = i >> 3, off = i & 7;
    if (off < 4) this.lo[lane] ^= b << (8 * off);
    else this.hi[lane] ^= b << (8 * (off - 4));
  }

  private getByte(i: number): number {
    const lane = i >> 3, off = i & 7;
    return off < 4 ? (this.lo[lane] >>> (8 * off)) & 0xff : (this.hi[lane] >>> (8 * (off - 4))) & 0xff;
  }

  update(data: Uint8Array): this {
    if (this.squeezing) throw new Error('sponge: update after squeeze');
    for (let i = 0; i < data.length; i++) {
      this.xorByte(this.pos++, data[i]);
      if (this.pos === this.rate) { keccakF(this.lo, this.hi); this.pos = 0; }
    }
    return this;
  }

  private finish(): void {
    this.xorByte(this.pos, this.ds);
    this.xorByte(this.rate - 1, 0x80);
    keccakF(this.lo, this.hi);
    this.pos = 0;
    this.squeezing = true;
  }

  /** Squeeze n more bytes (XOF streaming: successive calls continue the output stream). */
  read(n: number): Uint8Array {
    if (!this.squeezing) this.finish();
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      if (this.pos === this.rate) { keccakF(this.lo, this.hi); this.pos = 0; }
      out[i] = this.getByte(this.pos++);
    }
    return out;
  }
}

export const keccak256 = (...parts: Uint8Array[]): Uint8Array => {
  const s = new Sponge(136, 0x01);
  for (const p of parts) s.update(p);
  return s.read(32);
};
export const sha3_256 = (data: Uint8Array): Uint8Array => new Sponge(136, 0x06).update(data).read(32);
export const shake128 = (...parts: Uint8Array[]): Sponge => {
  const s = new Sponge(168, 0x1f);
  for (const p of parts) s.update(p);
  return s;
};
export const shake256 = (...parts: Uint8Array[]): Sponge => {
  const s = new Sponge(136, 0x1f);
  for (const p of parts) s.update(p);
  return s;
};
