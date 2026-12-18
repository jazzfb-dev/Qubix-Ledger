// Turns per-network scans into one explainable quantum-readiness assessment.
// Key insight: an EOA uses ONE secp256k1 key on every EVM chain, so a key revealed on any chain
// puts that account's balance at risk on all chains.

import type { NetworkScan } from './scanner.ts';

export type Grade = 'A' | 'B' | 'C' | 'D' | 'F' | 'R' | '?';

export interface Finding { severity: 'critical' | 'high' | 'medium' | 'info' | 'good'; text: string }

export interface Readiness {
  address: string;
  grade: Grade;
  label: string;
  score: number | null;
  summary: string;
  keyRevealed: boolean | null;
  revealedOn: string[];
  ecdsaControlledFunds: { network: string; symbol: string; balanceWei: string }[];
  pqRegistration: 'none' | 'unverified' | 'verified' | 'invalid';
  migrated: boolean;
  findings: Finding[];
  actions: string[];
  networksScanned: number;
  networksFailed: string[];
}

const SCORE: Record<Grade, number | null> = { A: 95, B: 80, C: 60, D: 40, F: 15, R: null, '?': null };

export function formatUnits(wei: string, decimals = 18, dp = 4): string {
  const v = BigInt(wei); const base = 10n ** BigInt(decimals);
  const whole = v / base; const frac = (v % base).toString().padStart(decimals, '0').slice(0, dp).replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : whole.toString();
}

export function assess(address: string, scans: NetworkScan[]): Readiness {
  const r = assessInner(address, scans);
  // any unreachable network caps the grade: the missing chain could hold funds or reveal the key
  if (r.networksFailed.length && ['A', 'B'].includes(r.grade)) return { ...r, grade: 'C', score: SCORE.C, label: `${r.label} (incomplete scan)` };
  return r;
}

function assessInner(address: string, scans: NetworkScan[]): Readiness {
  const ok = scans.filter(s => s.ok);
  const failed = scans.filter(s => !s.ok).map(s => s.network);
  const findings: Finding[] = [];
  const actions: string[] = [];
  const result = (grade: Grade, label: string, summary: string, extra: Partial<Readiness> = {}): Readiness => ({
    address, grade, label, score: SCORE[grade], summary, keyRevealed: null, revealedOn: [], ecdsaControlledFunds: [],
    pqRegistration: 'none', migrated: false, findings, actions, networksScanned: ok.length, networksFailed: failed, ...extra,
  });

  if (ok.length === 0) return result('?', 'Unknown', 'No network could be reached. Check RPC settings and try again.');
  if (ok.length * 2 < scans.length) {
    findings.push({ severity: 'high', text: `Only ${ok.length} of ${scans.length} networks answered (${failed.join(', ')} failed); not enough data to grade.` });
    return result('?', 'Incomplete scan', 'Too many networks could not be reached to give a reliable grade.');
  }
  if (failed.length) findings.push({ severity: 'high', text: `Could not reach: ${failed.join(', ')}. The key may be visible, or funds held, on those networks; the grade is capped at C.` });

  const ecdsa = ok.filter(s => s.accountType === 'eoa' || s.accountType === 'eip7702');
  const contracts = ok.filter(s => s.accountType === 'contract');
  const revealedOn = ecdsa.filter(s => s.revealsKey).map(s => s.network);
  const keyRevealed = ecdsa.length ? revealedOn.length > 0 : null;
  const funds = ecdsa.filter(s => BigInt(s.balanceWei ?? '0') > 0n).map(s => ({ network: s.network, symbol: s.symbol, balanceWei: s.balanceWei! }));

  // Registry state across networks (any chain counts; proofs are chain-bound)
  const regs = ok.map(s => s.registry).filter(r => r?.record && r.record.status !== 'None');
  const activeRegs = regs.filter(r => r!.record!.status === 'Active' || r!.record!.status === 'Migrated');
  const valid = activeRegs.filter(r => r!.proof?.valid);
  // a scheme this build cannot verify is "unverified", never "invalid"
  const invalid = activeRegs.filter(r => r!.proof && !r!.proof.valid && !('unsupported' in r!.proof && r!.proof.unsupported));
  const pqRegistration: Readiness['pqRegistration'] = valid.length ? 'verified' : invalid.length ? 'invalid' : activeRegs.length ? 'unverified' : 'none';
  const migrated = valid.some(r => r!.record!.status === 'Migrated');
  const registryDeployed = ok.some(s => s.registry?.deployed);

  for (const s of ok.filter(s => s.accountType === 'eip7702'))
    findings.push({ severity: 'high', text: `${s.name}: EIP-7702 delegated account (delegate ${s.delegate}). The original ECDSA key still has full control.` });
  if (keyRevealed) findings.push({ severity: funds.length ? 'critical' : 'medium', text: `ECDSA public key is visible on-chain (signed transactions on ${revealedOn.join(', ')}). It is the same key on every EVM chain.` });
  else if (keyRevealed === false) findings.push({ severity: 'info', text: 'No signed transactions found on the scanned networks, so the public key is not visible on-chain yet. Any transaction or publicly shared signed message (e.g. a permit or sign-in) would reveal it.' });
  for (const f of funds) findings.push({ severity: keyRevealed ? 'high' : 'medium', text: `${formatUnits(f.balanceWei)} ${f.symbol} on ${f.network} is controlled only by ECDSA.` });
  findings.push({ severity: 'medium', text: 'Only native balances are checked. ERC-20 tokens and NFTs held by this address are not counted in this version — check them separately.' });
  for (const c of contracts) findings.push({ severity: 'info', text: `${c.name}: smart contract account. Its safety depends on how it verifies signatures (e.g. Safe owners are usually ECDSA keys).` });
  for (const r of valid) {
    const rec = r!.record!;
    const date = new Date(rec.keyRegisteredAt * 1000).toISOString().slice(0, 10);
    findings.push({ severity: 'good', text: `Post-quantum key registered (${r!.algorithmName}) on ${date} and its binding proof verifies.${r!.trustedVerifier ? ' Also checked on-chain by a trusted verifier.' : ''}` });
    if (rec.nonce > 1) findings.push({ severity: 'info', text: `This owner has registered ${rec.nonce} keys; the current one dates from ${date}. Any key change is authorised by ECDSA, so judge the current key by its own date, not the account's first registration.` });
  }
  for (const r of activeRegs.filter(r => r!.proof && 'unsupported' in r!.proof && r!.proof.unsupported))
    findings.push({ severity: 'info', text: `A ${r!.algorithmName} key is registered; this build cannot verify its proof yet, so it counts as unverified.` });
  for (const r of invalid) findings.push({ severity: 'high', text: `A registered post-quantum key has an INVALID binding proof (${r!.proof!.valid ? '' : r!.proof!.reason}). Do not rely on it.` });
  for (const r of ok.map(s => s.registry).filter(r => r?.proofError)) findings.push({ severity: 'info', text: r!.proofError! });
  if (!registryDeployed) findings.push({ severity: 'info', text: 'Qubix registry not deployed or not configured on the scanned networks; registration status not checked.' });

  const extra = { keyRevealed, revealedOn, ecdsaControlledFunds: funds, pqRegistration, migrated };

  if (ecdsa.length === 0) {
    actions.push('Review which keys can authorise this contract and whether they are post-quantum.');
    return result('R', 'Review signers', 'This address is a smart contract on every scanned network; quantum risk depends on its signers.', extra);
  }
  if (migrated && funds.length === 0) {
    actions.push('Keep the ECDSA key offline and unused; it no longer protects anything.');
    actions.push('Confirm no ERC-20 tokens or NFTs remain at this address (not checked here).');
    return result('A', 'Migrated', 'Registered a verified post-quantum key and declared migration; no native funds remain under ECDSA control (tokens not checked).', extra);
  }
  if (migrated) {
    actions.push('Move the remaining balances to the account you migrated to.');
    return result('C', 'Migration incomplete', 'Migration declared, but funds are still controlled by the ECDSA key.', extra);
  }
  if (invalid.length && !valid.length) {
    actions.push('Register a new key with a valid binding proof (qubix bind) — the current registration cannot be trusted.');
  }
  if (keyRevealed && funds.length) {
    if (pqRegistration === 'verified') {
      actions.push('Move funds to a post-quantum-capable smart account (ERC-4337 / EIP-7702 wallet that verifies ML-DSA or hash-based signatures), then mark the record as migrated.');
      return result('D', 'Registered, still exposed', 'A post-quantum key is on record, but funds are still protected only by an ECDSA key that is visible on-chain.', extra);
    }
    actions.push('Generate a post-quantum key and register a binding proof now, while ECDSA is still secure (qubix keygen → qubix bind).');
    actions.push('Plan to move funds to a fresh address or a post-quantum-capable smart account.');
    return result('F', 'At risk', 'Funds are protected only by an ECDSA key that is already visible on-chain, and no verified post-quantum key is registered.', extra);
  }
  if (!keyRevealed && funds.length) {
    actions.push('Avoid reusing this address for outgoing transactions where possible; each one reveals the key.');
    if (pqRegistration !== 'verified') {
      actions.push('Register a post-quantum key. Note: sending the registration transaction from this address reveals its key, so prefer doing it from the account you will migrate to.');
      return result('C', 'Hidden key, unregistered', 'The ECDSA public key is not yet visible on-chain, but no post-quantum key is registered.', extra);
    }
    return result('B', 'Prepared', 'Public key not visible on-chain and a verified post-quantum key is registered.', extra);
  }
  // no native ECDSA-controlled funds — tokens are not checked, so do not over-reassure
  actions.push('Check this address for ERC-20 tokens and NFTs; they are not counted here.');
  if (keyRevealed) {
    actions.push('Do not send new funds to this address; use a post-quantum-capable account instead.');
    return result('C', 'No native funds (key visible)', 'The ECDSA key is visible on-chain but holds no native balance. Token holdings were not checked.', extra);
  }
  return result('B', 'Low exposure', 'No native funds and the key is not visible on-chain. Token holdings were not checked.', extra);
}
