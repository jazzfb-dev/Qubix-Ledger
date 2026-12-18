# Qubix Ledger — MVP v0.2

**Quantum-aware. Multi-chain. Secure.**
Qubix Ledger is a lightweight, multi-chain security infrastructure designed to help blockchain applications transition towards post-quantum cryptographic protection.

This MVP does three useful things today, across 8 EVM networks:

1. **Exposure scanner** — for any address, finds out whether its ECDSA public key is already visible on-chain, how much native balance that key controls on each chain, and whether it is a plain EOA, an EIP-7702-delegated EOA or a contract. One secp256k1 key is shared across every EVM chain, so a key revealed on one chain puts balances on *all* chains at risk; the scanner accounts for that.
2. **Post-quantum key registry** — `QubixLedgerRegistry.sol` lets an account publish an ML-DSA (FIPS 204) public key plus a *binding proof*: an EIP-712 digest over (owner, algorithm, keyHash, nonce, chainId, registry) signed by the post-quantum key. This is pre-Q-day evidence of who owns which PQ key, usable by wallets, apps and future recovery mechanisms.
3. **Security API + dashboard** — grades an address A–F with plain-language findings and next steps, verifies binding proofs, and builds registration calldata.

Everything runs on **Node ≥ 22.18 with zero npm dependencies** (Node runs the TypeScript directly).

## Quick start (no internet needed)

```bash
node src/cli.ts devnet          # 8 simulated chains + demo accounts + API + dashboard
# open http://127.0.0.1:8787  → pick "devnet" and click the demo accounts
```

Full flow against the local devnet, in a second terminal:

```bash
export QUBIX_DEVNET_PORT=8545
node src/cli.ts keygen --out key.json                       # ML-DSA-65 key, file mode 600
node src/cli.ts bind --key key.json --owner 0x8888888888888888888888888888888888888888 --network dev-base
node src/cli.ts devnet-send --binding binding.json          # simulates the owner's transaction
node src/cli.ts verify --binding binding.json --network dev-base
node src/cli.ts scan 0x8888888888888888888888888888888888888888 --set devnet
```

## Real networks

```bash
node src/cli.ts scan 0xYourAddress --set mainnet            # public RPCs, no keys needed
node src/cli.ts serve --set mainnet                         # API + dashboard on 127.0.0.1:8787
```

Default RPCs are public endpoints; override any of them with `QUBIX_RPC_<NETWORK>` (e.g. `QUBIX_RPC_ETHEREUM=https://…`) or `qubix.config.json` (see `qubix.config.example.json`).

| Mainnet | Testnet |
|---|---|
| Ethereum (1) | Sepolia (11155111) |
| Arbitrum One (42161) | Arbitrum Sepolia (421614) |
| OP Mainnet (10) | OP Sepolia (11155420) |
| Base (8453) | Base Sepolia (84532) |
| Polygon PoS (137) | Polygon Amoy (80002) |
| BNB Smart Chain (56) | BNB Testnet (97) |
| Avalanche C-Chain (43114) | Avalanche Fuji (43113) |
| Linea (59144) | Linea Sepolia (59141) |

### Deploy the registry to the 8 testnets

Requires [Foundry](https://book.getfoundry.sh). The contract is deployed through the standard CREATE2 factory, so it has the **same address on every chain**.

```bash
cd contracts
forge install foundry-rs/forge-std --no-git
forge test -vv                                   # contract test suite incl. fuzzing
cast wallet import qubix-deployer --interactive  # keystore; never put a raw private key in env
./deploy-testnets.sh qubix-deployer
```

Then set the printed address: `export QUBIX_REGISTRY=0x…` (or `"registry"` in `qubix.config.json`), and set each network's `fromBlock` to its deployment block so proof lookups stay fast. Without it, the scanner falls back to searching recent blocks in chunks. Registering a key on a testnet:

```bash
node src/cli.ts bind --key key.json --owner 0xYOU --network sepolia
cast send $QUBIX_REGISTRY "registerKey(uint8,bytes,bytes)" 2 $(jq -r .publicKey binding.json) $(jq -r .proof binding.json) \
  --rpc-url https://ethereum-sepolia-rpc.publicnode.com --account <your-keystore>
```

Qubix never asks for or handles ECDSA private keys: you send the transaction with your own wallet.

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | liveness |
| GET | `/api/networks?set=mainnet\|testnet` | networks and registry addresses |
| GET | `/api/algorithms` | supported PQ algorithms |
| GET | `/api/readiness/:address?set=…` | full multi-chain assessment (cached 30 s, rate-limited) |
| POST | `/api/bindings/verify` | verify a binding proof JSON |
| POST | `/api/bindings/calldata` | build `registerKey` calldata from public key + proof |

## Website

The brand site lives in `site/`: a Cloudflare Worker serving `site/public/index.html` with security headers. Deploy with `cd site && npx wrangler deploy`. The lite paper PDF is in `docs/lite-paper/`.

## Architecture

```
src/crypto/   keccak.ts (Keccak/SHAKE)  mldsa.ts (FIPS 204, cross-checked with OpenSSL)
src/core/     binding.ts (EIP-712 digest + ML-DSA proof)  registry.ts (calldata, decoders, reference model)
              scanner.ts (8-chain JSON-RPC)  readiness.ts (A–F grading)  networks.ts  abi.ts  rpc.ts
src/api/      server.ts (Security API + dashboard host)
src/devnet/   devnet.ts (local 8-chain simulator with demo scenarios — not a real chain)
src/cli.ts    keygen | bind | verify | scan | serve | devnet | devnet-send | networks | algorithms
contracts/    QubixLedgerRegistry.sol, Foundry tests, CREATE2 deploy script
dashboard/    static HTML/JS/CSS (strict CSP, no inline script)
docs/         RESEARCH.md (what the research changed)  SECURITY.md (threat model + audit log)
```

## Grades

| Grade | Meaning |
|---|---|
| A | Verified PQ key registered, migration declared, no native funds left under ECDSA |
| B | Key not visible and no native funds, or key hidden + verified PQ key registered |
| C | Key hidden but unregistered, visible key with no native funds (tokens unchecked), migration with funds left behind, or any network unreachable |
| D | Verified PQ key registered, but funds still under an ECDSA key that is visible on-chain |
| F | Funds under a visible ECDSA key and no verified PQ key |
| R | Smart contract account — depends on its signers |

## Tests

```bash
npm test            # 32 tests: crypto KATs, OpenSSL interop, registry model, scanner, API, CLI end-to-end, audit regressions
npm run typecheck   # strict TypeScript (needs `tsc` and @types/node)
```

## Limitations (read before relying on it)

- **Testnet MVP, not audited.** Do not use it to protect real value.
- The registry is written by ECDSA-authorised transactions. It is *evidence established before Q-day*, not a quantum-proof lock. Whoever controls the ECDSA key, including a future quantum attacker, can rotate the PQ key. Every rotation is visible (`keyRegisteredAt` resets and a new event is emitted), so judge the **current** key by its own date and history. See docs/SECURITY.md.
- Binding proofs are verified off-chain by default. On-chain ML-DSA verification costs ~1.2M+ gas in Solidity today; `registerKeyVerified` accepts any `IPQVerifier`, and readers choose which verifier addresses to trust.
- SLH-DSA and FN-DSA keys can be registered but their proofs are not verified in this build (FN-DSA / FIPS 206 is not final).
- Native balances only — ERC-20 tokens and NFTs are not counted. Off-chain signatures (permits, sign-in messages) can also reveal a key and cannot be detected on-chain.
- The ML-DSA implementation is correct against OpenSSL but not constant-time; for high-value keys, sign on dedicated hardware.
- The Solidity contract has a full Foundry test suite but was written without access to a compiler; run `forge test` before deploying.

## QUBIX token (proposed)

A token is planned but **not issued**. Its role is to pay for, secure and govern this migration layer; registering a post-quantum key stays free. Proposed parameters:
- **Supply:** 587,000,000 QUBIX, 18 decimals, minted once on Ethereum, no mint function.
- **Cross-chain:** moves across the 8 networks via Chainlink CCIP.
- **Main use:** a bond that attestors stake to vouch for binding proofs. Anyone can challenge a proof by running the full on-chain ML-DSA check, and a false attestation loses its bond.
- **Revenue:** part of Security API revenue buys back QUBIX.

Issuance waits on three things: a trademark and name check (an unrelated Qubix (QBX) token exists on Solana), legal review in the UK, EU and US, and two audits. See the QUBIX token outline and lite paper v0.3 for details.
