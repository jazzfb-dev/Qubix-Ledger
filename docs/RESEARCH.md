# Research notes (December 2026) and how they shaped the build

## Threat timeline
- Resource estimates for breaking secp256k1 keep falling. Google Quantum AI's March 2026 estimate put the attack at under 500,000 superconducting qubits; IonQ (September 2026) compiled it to ~19,400 trapped-ion qubits at ~26 days per attempt.
- Best 2026 hardware is ~1,000–1,200 physical qubits with at most ~100 logical qubits, versus ~1,200–1,450 logical qubits needed. No cryptographically relevant quantum computer exists yet.
- **Design impact:** the product is framed as "quantum-aware" preparation, not a claim of present-day quantum safety.

## Ethereum's direction
- The Ethereum Foundation set up a dedicated post-quantum team in 2026 and targets around 2029 for L1 post-quantum security. Its November 2026 posts favour **hash-based signatures** (leanXMSS for validators).
- User accounts are expected to migrate via **account abstraction** (EIP-7702, ERC-4337, EIP-8141 frame transactions). EIP-7702 delegation does not remove the original ECDSA key's control.
- Draft EIPs relevant to us: EIP-8051 (ML-DSA verify precompile), EIP-8355 (ML-DSA precompile with standard encodings), EIP-8052 (Falcon), EIP-8164 (native key delegation to ML-DSA-44), EIP-8425 (quantum freeze + account recovery). None is scheduled yet.
- OP Stack published a roadmap to deprecate ECDSA EOAs in favour of PQ smart accounts over ~10 years.
- **Design impact:**
  - algorithm agility (ML-DSA ×3, SLH-DSA, FN-DSA ids)
  - the binding digest is a standard EIP-712 hash that a future precompile or verifier can check unchanged (`IPQVerifier` hook)
  - the scanner flags EIP-7702 accounts as still ECDSA-controlled
  - `firstRegisteredAt` is immutable, so records can serve as pre-Q-day evidence for recovery schemes such as EIP-8425

## On-chain verification cost
- NIST-compliant ML-DSA verification in Solidity: 8.09M gas (ZKNox ETHDILITHIUM), now ~1.23M with Fireblocks' verifier. Falcon-512 is ~0.4–2M gas. Precompile drafts target a few thousand gas.
- **Design impact:** off-chain verification by default, with optional on-chain verification through a caller-chosen verifier. The full public key and proof are emitted in the event log, so anyone can verify without trusting Qubix.

## Standards status
- FIPS 203/204/205 (ML-KEM, ML-DSA, SLH-DSA) are final. FN-DSA (FIPS 206) is still a draft. **Design impact:** ML-DSA-65 is the default; FN-DSA ids are marked draft and not verified.

## Prior art
- Project Eleven's *yellowpages*: an off-chain registry linking Bitcoin addresses to PQ keys, audited by Cure53. It treats exposed public keys as sensitive and points to the trust problem of web-only clients.
- Bitcoin BIP-360 (P2MR) removes Taproot's key-path spend to cut long-exposure risk. It is still a draft.
- **Design impact:** Qubix is the EVM-native, on-chain, multi-chain counterpart. It ships a CLI (no web trust needed for key handling) and warns that sending the registration transaction reveals a hidden key.

## Sources
- Ethereum Foundation post-quantum plans: thequantuminsider.com (27 Nov 2026), secria.me, defillama.com/quantum-readiness/ethereum
- EIP-8051: eips.ethereum.org/EIPS/eip-8051 · EIP-8164: eips.ethereum.org/EIPS/eip-8164 · EIP-8425: eips.ethereum.org/EIPS/eip-8425
- PQ precompile/gas survey: arxiv.org/abs/2611.08108 · Fireblocks ML-DSA verifier: fireblocks.com/blog/post-quantum-signatures-ethereum-cheaper-gas
- Quantum estimates: postquantum.com (IonQ secp256k1 estimate), arxiv.org/abs/2606.14484 (Quantum Horizon)
- FN-DSA status: csrc.nist.gov (FIPS 206 status update), encryptionconsulting.com
- BIP-360: bips.dev/360 · Project Eleven: blog.projecteleven.com/posts/the-trust-model-of-yellowpages-v1
- OP Stack: optimism.io/blog/a-post-quantum-roadmap-for-the-superchain
