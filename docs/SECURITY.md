# Security model and audit log

## Trust model
- **Qubix never handles ECDSA private keys.** Users send registry transactions with their own wallet.
- **PQ secret keys stay local.** `qubix keygen` writes a 32-byte FIPS 204 seed to a file with mode 600 and refuses to overwrite it without `--force`. `loadKey` warns if the file is readable by others.
- **No trusted server.** Full public keys and proofs are emitted on-chain, so anyone can re-verify them. The API only adds convenience.
- **Registry:** no owner, admin, upgrade path or funds. Optional verifiers are called with STATICCALL, so they cannot change state or re-enter.
- **Binding proofs** are ML-DSA signatures (context string `QUBIX-LEDGER/BIND/v1`) over an EIP-712 digest of owner, algorithm, key hash and nonce, with chainId and registry in the domain. A proof cannot be replayed across chains, registries, owners or rotations.

## What the registry does NOT protect against
Records are authorised by the owner's ECDSA key. Once a quantum computer can recover that key, an attacker can rotate the PQ key, mark the account migrated, or revoke it. Every rotation is visible: `keyRegisteredAt` resets and a new `KeyRegistered` event is emitted. Readers must judge the **current** key by its own registration date and history, never by the account's first registration. Hard protection needs one of these:
- on-chain enforcement that a PQ signature from the current key is required for changes (possible with `registerKeyVerified` once verification is affordable), or
- protocol-level support such as EIP-8164 or EIP-8425.

## Audit log (v0.2)

Each part was audited as it was built. Bugs were fixed and covered by tests before moving on, and an independent review pass followed.

### Found during build
| # | Area | Issue | Fix |
|---|---|---|---|
| B1 | Contract | `bytes public constant` may not compile | Changed to a `string` constant, converted with `bytes(...)` at the call site |
| B2 | Contract | 8-argument event plus locals risked stack-too-deep | Scoped block; `via_ir = true` |
| B3 | Binding | A non-string `keyHash` from the API could throw | Type-checked, returns invalid instead |
| B4 | API | HEAD on dashboard files returned 404 | HEAD supported |
| B5 | API | `serve` allowed the devnet set, letting a public server be made to call localhost | Devnet allowed only with the `devnet` command |
| B6 | Dashboard | Spacing override; long addresses overflowed on mobile | CSS fixed and re-rendered in a headless browser |
| B7 | Tests | CLI test deadlocked (blocking spawn while the devnet ran in the same process) | Async spawn |

### Independent review (all fixed, each with a regression test)
| # | Severity | Issue | Fix |
|---|---|---|---|
| 1 | High | `firstRegisteredAt` survived key rotation, so an attacker who rotated after Q-day inherited the early date | New `keyRegisteredAt` resets on rotation; findings show the key's own date and the rotation count; docs corrected |
| 2 | Medium | SLH-DSA/FN-DSA proofs, which this build cannot verify, were reported as "INVALID" | Flagged `unsupported` and counted as unverified |
| 3 | Medium | A visible key with tokens but zero native balance graded B | Token caveat always shown; this case is now C |
| 4 | Medium | Full-range `eth_getLogs` is often refused by public RPCs, so proofs would never verify | Falls back to a backwards search in 10k-block chunks; `fromBlock` can be configured |
| 5 | Medium | Timeout did not cover the response body, so a slow RPC could hang a scan | One deadline covers the body; streamed with a 20 MB cap |
| 6 | Low/Med | Failed networks did not lower the grade | Any failure caps the grade at C; majority failure gives "?" |
| 7 | Low | `keygen --force` kept old file permissions; check-then-write race | `wx` flag, `chmod 600`, warning on load |
| 8 | Low | `verify --network` accepted revoked records and ignored chain, registry and nonce | All are checked |
| 9 | Low | Calldata endpoint skipped the proof length check and rate limit | Length checked; proof verified when the binding context is supplied; rate-limited |
| 10 | Low | Malformed percent-escape in the URL caused a 500 | Returns 400 |
| 11 | Low | Devnet RPC could be driven by any website | Requires `application/json` |
| 12 | Low | The Solidity "SDK vector" test did not compare against TypeScript | Shared fixed digest vector asserted in both suites |

### Verified correct by the reviewer
- Contract and TypeScript match byte-for-byte: typehashes, domain separator, digest encoding, `getRecord` layout, and `KeyRegistered` topics and data.
- CREATE2 address prediction.
- STATICCALL semantics for verifiers.
- ML-DSA rejected 1,200 malformed or random signatures.
- No SSRF, path traversal or XSS found.
- Strict CSP; 64 KB body cap.

## Not yet done
- No external audit.
- Solidity not compiled in this environment; run `forge test` (the suite includes fuzzing).
- ML-DSA is not constant-time.
- ERC-20 balances are not scanned.
