// Algorithm identifiers shared by the contract, SDK, API and dashboard.
// Keep in sync with QubixLedgerRegistry.publicKeyLength().

import { ML_DSA_44, ML_DSA_65, ML_DSA_87, type MLDSAParams } from '../crypto/mldsa.ts';

export interface Algorithm {
  id: number;
  name: string;
  standard: string;
  family: 'lattice' | 'hash';
  publicKeyBytes: number;
  maxSignatureBytes: number;
  /** true when this build can verify binding proofs for the scheme */
  verifiable: boolean;
  mldsa?: MLDSAParams;
  note?: string;
}

export const ALGORITHMS: Algorithm[] = [
  { id: 1, name: 'ML-DSA-44', standard: 'FIPS 204', family: 'lattice', publicKeyBytes: 1312, maxSignatureBytes: 2420, verifiable: true, mldsa: ML_DSA_44 },
  { id: 2, name: 'ML-DSA-65', standard: 'FIPS 204', family: 'lattice', publicKeyBytes: 1952, maxSignatureBytes: 3309, verifiable: true, mldsa: ML_DSA_65, note: 'Recommended default' },
  { id: 3, name: 'ML-DSA-87', standard: 'FIPS 204', family: 'lattice', publicKeyBytes: 2592, maxSignatureBytes: 4627, verifiable: true, mldsa: ML_DSA_87 },
  { id: 4, name: 'SLH-DSA-SHA2-128s', standard: 'FIPS 205', family: 'hash', publicKeyBytes: 32, maxSignatureBytes: 7856, verifiable: false, note: 'Hash-based; proof stored, verification planned' },
  { id: 5, name: 'SLH-DSA-SHAKE-128s', standard: 'FIPS 205', family: 'hash', publicKeyBytes: 32, maxSignatureBytes: 7856, verifiable: false, note: 'Hash-based; proof stored, verification planned' },
  { id: 6, name: 'FN-DSA-512', standard: 'FIPS 206 (draft)', family: 'lattice', publicKeyBytes: 897, maxSignatureBytes: 666, verifiable: false, note: 'Standard not final' },
  { id: 7, name: 'FN-DSA-1024', standard: 'FIPS 206 (draft)', family: 'lattice', publicKeyBytes: 1793, maxSignatureBytes: 1280, verifiable: false, note: 'Standard not final' },
];

export const DEFAULT_ALGORITHM = 2;

export function algorithmById(id: number): Algorithm | undefined {
  return ALGORITHMS.find(a => a.id === id);
}

export function algorithmByName(name: string): Algorithm | undefined {
  const n = name.trim().toUpperCase();
  return ALGORITHMS.find(a => a.name.toUpperCase() === n);
}
