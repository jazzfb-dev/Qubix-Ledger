import { test } from 'node:test';
import assert from 'node:assert/strict';
import { RegistryModel, RegistryError, calldata, decodeRecord, encodeRecordReturn, decodeKeyRegistered } from '../src/core/registry.ts';
import { DevChain } from '../src/devnet/devnet.ts';
import { createBinding, verifyBinding, bindingDigest, domainSeparator } from '../src/core/binding.ts';
import { keygen, ML_DSA_65, ML_DSA_44 } from '../src/crypto/mldsa.ts';
import { keccak256 } from '../src/crypto/keccak.ts';
import { toHex } from '../src/crypto/bytes.ts';
import { algorithmById, ALGORITHMS } from '../src/core/algorithms.ts';
import { checksumAddress } from '../src/core/abi.ts';

const alice = checksumAddress('0x00000000000000000000000000000000000a11ce');
const bob = checksumAddress('0x0000000000000000000000000000000000000b0b');
const REG = '0x000000000000000000000000000000000000b1c5';
const pk = (n: number, fill = 1) => new Uint8Array(n).fill(fill);
const code = (fn: () => unknown) => { try { fn(); } catch (e) { return (e as RegistryError).code; } return 'no-revert'; };

test('algorithm table matches contract publicKeyLength()', () => {
  const contract: Record<number, number> = { 1: 1312, 2: 1952, 3: 2592, 4: 32, 5: 32, 6: 897, 7: 1793 };
  for (const a of ALGORITHMS) assert.equal(a.publicKeyBytes, contract[a.id], a.name);
  for (const a of ALGORITHMS.filter(a => a.mldsa)) assert.equal(a.mldsa!.publicKeyBytes, a.publicKeyBytes);
});

test('model: register / rotate / migrate / revoke mirror the contract', () => {
  const m = new RegistryModel(REG, 11155111);
  assert.equal(m.getRecord(alice).status, 'None');
  assert.equal(code(() => m.markMigrated(alice, bob, 1)), 'NotActive');
  assert.equal(code(() => m.revoke(alice, 1)), 'NothingToRevoke');
  assert.equal(code(() => m.registerKey(alice, 9, pk(32), pk(1), 1)), 'UnknownAlgorithm');
  assert.equal(code(() => m.registerKey(alice, 2, pk(1951), pk(1), 1)), 'BadPublicKeyLength');
  assert.equal(code(() => m.registerKey(alice, 2, pk(1952), new Uint8Array(), 1)), 'BadProofLength');
  assert.equal(code(() => m.registerKey(alice, 2, pk(1952), pk(8193), 1)), 'BadProofLength');

  const ev = m.registerKey(alice, 2, pk(1952), pk(1), 100);
  assert.equal(ev.nonce, 0);
  let r = m.getRecord(alice);
  assert.deepEqual([r.status, r.nonce, r.firstRegisteredAt, r.keyHash], ['Active', 1, 100, toHex(keccak256(pk(1952)))]);

  m.registerKey(alice, 1, pk(1312, 2), pk(1), 200);
  r = m.getRecord(alice);
  assert.deepEqual([r.algorithm, r.nonce, r.firstRegisteredAt, r.keyRegisteredAt, r.updatedAt], [1, 2, 100, 200, 200], 'rotation resets key age');

  assert.equal(code(() => m.markMigrated(alice, alice, 300)), 'BadMigrationTarget');
  assert.equal(code(() => m.markMigrated(alice, '0x0000000000000000000000000000000000000000', 300)), 'BadMigrationTarget');
  m.markMigrated(alice, bob, 300);
  assert.equal(m.getRecord(alice).status, 'Migrated');
  m.revoke(alice, 400);
  assert.equal(m.getRecord(alice).status, 'Revoked');
  assert.equal(code(() => m.revoke(alice, 500)), 'NothingToRevoke');
  assert.equal(m.getRecord(bob).status, 'None');
});

test('model: on-chain verifier hook receives the exact binding digest', () => {
  const m = new RegistryModel(REG, 1);
  const k = keygen(ML_DSA_44);
  const b = createBinding({ owner: alice, chainId: 1, registry: REG, algorithm: 1, publicKey: k.publicKey, nonce: 0 }, k.secretKey);
  let seen = '';
  m.registerKey(alice, 1, k.publicKey, new Uint8Array(Buffer.from(b.proof.slice(2), 'hex')), 1, { address: bob, verify: (_a, _p, d) => { seen = toHex(d); return true; } });
  assert.equal(seen, b.digest);
  assert.equal(m.getRecord(alice).verifier, bob);
  assert.equal(code(() => m.registerKey(alice, 1, k.publicKey, pk(1), 2, { address: bob, verify: () => false })), 'ProofRejected');
});

test('record ABI round trip', () => {
  const r = { algorithm: 2, status: 'Migrated' as const, nonce: 3, firstRegisteredAt: 1700000000, keyRegisteredAt: 1750000000, updatedAt: 1800000000, keyHash: toHex(keccak256(pk(4))), migratedTo: bob, verifier: '0x0000000000000000000000000000000000000000' };
  assert.deepEqual(decodeRecord(encodeRecordReturn(r)), r);
  assert.throws(() => decodeRecord('0x1234'));
});

test('end to end on a simulated chain: calldata → tx → event log → proof verifies', () => {
  const chain = new DevChain(84532);
  const k = keygen(ML_DSA_65);
  const nonce = chain.registry.getRecord(alice).nonce;
  const b = createBinding({ owner: alice, chainId: 84532, registry: chain.registry.address, algorithm: 2, publicKey: k.publicKey, nonce }, k.secretKey);
  const data = calldata.registerKey(2, k.publicKey, Buffer.from(b.proof.slice(2), 'hex'));
  assert.equal(chain.send(alice, chain.registry.address, data).status, 'success');
  assert.equal(chain.acct(alice).nonce, 1, 'sending the tx reveals the sender key');

  const rec = decodeRecord(chain.handle('eth_call', [{ to: chain.registry.address, data: calldata.getRecord(alice) }]) as string);
  assert.equal(rec.keyHash, b.keyHash);
  const logs = chain.handle('eth_getLogs', [{ address: chain.registry.address, topics: [null, '0x' + alice.slice(2).toLowerCase().padStart(64, '0')] }]) as any[];
  assert.equal(logs.length, 1);
  const ev = decodeKeyRegistered(logs[0]);
  assert.equal(ev.digest, b.digest);
  assert.equal(verifyBinding({ owner: ev.owner, chainId: 84532, registry: chain.registry.address, algorithm: ev.algorithm, nonce: ev.nonce, publicKey: ev.publicKey, proof: ev.proof }).valid, true);

  // replay: the same proof cannot be reused for the next nonce
  const again = chain.send(alice, chain.registry.address, data);
  assert.equal(again.status, 'success', 'registry stores it (no on-chain verification)…');
  const ev2 = decodeKeyRegistered((chain.handle('eth_getLogs', [{}]) as any[])[1]);
  assert.equal(verifyBinding({ owner: ev2.owner, chainId: 84532, registry: chain.registry.address, algorithm: 2, nonce: ev2.nonce, publicKey: ev2.publicKey, proof: ev2.proof }).valid, false, '…but the replayed proof fails verification');

  // invalid calls revert without state change
  const bad = chain.send(alice, chain.registry.address, calldata.markMigrated(alice));
  assert.deepEqual([bad.status, bad.error], ['reverted', 'BadMigrationTarget']);
  assert.ok(algorithmById(rec.algorithm));
});

test('shared digest vector (identical assertion in contracts/test: test_digest_matchesSdkVector)', () => {
  assert.equal(toHex(domainSeparator(11155111, REG)), '0xcaa32d220c4167dbbe1b51374b6f74b1753b941a35b257698f562d4e848e1142');
  assert.equal(toHex(bindingDigest({ owner: alice, chainId: 11155111, registry: REG, algorithm: 2, keyHash: keccak256(new Uint8Array(1952).fill(0x11)), nonce: 0 })),
    '0x3e4121e8ca3c461b7067e68482d9b6fb8ad1e096359611ae876053fcf4ba6aa4');
});

test('model: zero verifier rejected like the contract', () => {
  const m = new RegistryModel(REG, 1);
  assert.equal(code(() => m.registerKey(alice, 4, pk(32), pk(1), 1, { address: '0x0000000000000000000000000000000000000000', verify: () => true })), 'ZeroVerifier');
});
