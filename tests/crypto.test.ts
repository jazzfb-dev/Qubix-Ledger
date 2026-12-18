import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { keccak256, sha3_256, shake128, shake256 } from '../src/crypto/keccak.ts';
import { toHex, fromHex, utf8 } from '../src/crypto/bytes.ts';
import * as M from '../src/crypto/mldsa.ts';
import { abiEncode, checksumAddress, selector } from '../src/core/abi.ts';
import { createBinding, verifyBinding, DOMAIN_TYPEHASH } from '../src/core/binding.ts';

const P: Record<string, M.MLDSAParams> = { 'ML-DSA-44': M.ML_DSA_44, 'ML-DSA-65': M.ML_DSA_65, 'ML-DSA-87': M.ML_DSA_87 };

test('keccak256 known vectors', () => {
  assert.equal(toHex(keccak256(new Uint8Array())), '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
  assert.equal(toHex(keccak256(utf8('abc'))), '0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45');
});

test('sponge matches Node SHA3-256 / SHAKE across block boundaries', () => {
  for (const n of [0, 1, 135, 136, 137, 167, 168, 169, 1000]) {
    const d = randomBytes(n);
    assert.equal(toHex(sha3_256(d), false), createHash('sha3-256').update(d).digest('hex'));
    const s = shake128(d); const streamed = new Uint8Array([...s.read(5), ...s.read(400)]);
    assert.equal(toHex(streamed, false), createHash('shake128', { outputLength: 405 }).update(d).digest('hex'));
    assert.equal(toHex(shake256(d).read(300), false), createHash('shake256', { outputLength: 300 }).update(d).digest('hex'));
  }
});

test('EIP-55 vectors and bad checksum rejected', () => {
  for (const a of ['0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359', '0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB'])
    assert.equal(checksumAddress(a.toLowerCase()), a);
  assert.throws(() => checksumAddress('0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD'));
  assert.throws(() => checksumAddress('0x1234'));
});

test('ABI selector and EIP-712 example domain separator', () => {
  assert.equal(toHex(selector('transfer(address,uint256)')), '0xa9059cbb');
  const ds = keccak256(abiEncode([
    { type: 'bytes32', value: DOMAIN_TYPEHASH }, { type: 'bytes32', value: keccak256(utf8('Ether Mail')) },
    { type: 'bytes32', value: keccak256(utf8('1')) }, { type: 'uint', value: 1n },
    { type: 'address', value: '0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC' }]));
  assert.equal(toHex(ds), '0xf2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f');
});

test('ML-DSA: OpenSSL known-answer vectors (keygen from seed + verify)', () => {
  const { vectors } = JSON.parse(readFileSync(new URL('./vectors/mldsa-openssl.json', import.meta.url), 'utf8'));
  assert.ok(vectors.length >= 12);
  for (const v of vectors) {
    const p = P[v.alg];
    assert.equal(toHex(M.keygen(p, fromHex(v.seed)).publicKey, false), v.pk, `${v.alg} public key from seed`);
    assert.ok(M.verify(p, fromHex(v.pk), fromHex(v.msg), fromHex(v.sig), fromHex(v.ctx)), `${v.alg} verify`);
    assert.ok(!M.verify(p, fromHex(v.pk), fromHex(v.msg), fromHex(v.sig), utf8('wrong-ctx')), 'wrong context rejected');
  }
});

test('ML-DSA: round trip, tampering and malformed input', () => {
  for (const p of Object.values(P)) {
    const k = M.keygen(p);
    assert.equal(k.publicKey.length, p.publicKeyBytes);
    assert.equal(k.secretKey.length, p.secretKeyBytes);
    const msg = utf8('qubix');
    const sig = M.sign(p, k.secretKey, msg);
    assert.equal(sig.length, p.signatureBytes);
    assert.ok(M.verify(p, k.publicKey, msg, sig));
    assert.ok(!M.verify(p, k.publicKey, utf8('qubiX'), sig), 'message change');
    const flipped = sig.slice(); flipped[sig.length - p.omega - p.k - 5] ^= 0x10;
    assert.ok(!M.verify(p, k.publicKey, msg, flipped), 'z tamper');
    const badHint = sig.slice(); badHint[sig.length - 1] = p.omega + 1;
    assert.ok(!M.verify(p, k.publicKey, msg, badHint), 'hint count > omega');
    assert.ok(!M.verify(p, k.publicKey, msg, sig.slice(1)), 'short signature');
    assert.ok(!M.verify(p, k.publicKey.slice(1), msg, sig), 'short key');
    // deterministic signing is reproducible
    assert.deepEqual(M.sign(p, k.secretKey, msg, undefined, { deterministic: true }), M.sign(p, k.secretKey, msg, undefined, { deterministic: true }));
  }
  assert.throws(() => M.sign(M.ML_DSA_44, M.keygen(M.ML_DSA_44).secretKey, utf8('x'), new Uint8Array(256)));
});

test('ML-DSA: TypeScript signatures verify in OpenSSL (skipped if pyca/cryptography absent)', (t) => {
  const probe = spawnSync('python3', ['-c', 'from cryptography.hazmat.primitives.asymmetric import mldsa'], { encoding: 'utf8' });
  if (probe.status !== 0) { t.skip('python3 cryptography with ML-DSA not installed'); return; }
  const items = Object.entries(P).flatMap(([alg, p]) => [0, 1].map(i => {
    const k = M.keygen(p); const msg = randomBytes(40 + i); const ctx = i ? utf8('QUBIX-LEDGER/BIND/v1') : new Uint8Array();
    return { alg, pk: toHex(k.publicKey, false), msg: toHex(msg, false), ctx: toHex(ctx, false), sig: toHex(M.sign(p, k.secretKey, msg, ctx), false) };
  }));
  const script = new URL('./interop/verify_ts_signatures.py', import.meta.url).pathname;
  assert.ok(existsSync(script));
  const r = spawnSync('python3', [script], { input: JSON.stringify(items), encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), { checked: items.length, failed: 0 });
});

test('binding: create, verify, and reject every field change', () => {
  const k = M.keygen(M.ML_DSA_65);
  const base = { owner: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', chainId: 11155111, registry: '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359', algorithm: 2, publicKey: k.publicKey, nonce: 0 };
  const b = createBinding(base, k.secretKey);
  assert.equal(verifyBinding(b).valid, true);
  assert.equal(verifyBinding({ ...b, owner: '0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB' }).valid, false);
  assert.equal(verifyBinding({ ...b, chainId: '1' }).valid, false);
  assert.equal(verifyBinding({ ...b, nonce: '1' }).valid, false);
  assert.equal(verifyBinding({ ...b, registry: '0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB' }).valid, false);
  assert.equal(verifyBinding({ ...b, algorithm: 1 }).valid, false);
  assert.equal(verifyBinding({ ...b, keyHash: '0x' + '00'.repeat(32) }).valid, false);
  assert.equal(verifyBinding({ ...b, proof: 'zz' }).valid, false);
  assert.equal(verifyBinding({ ...b, algorithm: 99 }).valid, false);
  // mismatched secret key is refused at creation
  assert.throws(() => createBinding(base, M.keygen(M.ML_DSA_65).secretKey));
});
