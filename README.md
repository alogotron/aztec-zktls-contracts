# Aztec zkTLS Contracts

Four Noir smart contracts for the [Aztec](https://aztec.network/) blockchain, leveraging the [Primus Labs + HashCloak zkTLS Verifier](https://github.com/hashcloak/zktls-verification-noir) to prove real-world web data on-chain — without a trusted oracle.

Built on top of: **[Primus Labs + HashCloak zkTLS Verifier for Noir](https://github.com/hashcloak/zktls-verification-noir)**

---

## Contracts

| # | Contract name | Purpose | Attestation type | Key privacy property |
|---|---|---|---|---|
| 01 | `price_threshold_verifier` | Trustless prediction market settlement — prove an asset price crossed a threshold using CoinGecko zkTLS data | Hash-based | Price value is public at settlement; no oracle trust required |
| 02 | `github_identity_verifier` | Link a GitHub account to an Aztec wallet address permanently on-chain | Hash-based **and** commitment-based | Hash path: username is public. Comm path: username stays in ZK, only a pseudonymous `github_id_hash` is recorded |
| 03 | `contributor_gate` | Access control gate — only GitHub users with `public_repos >= threshold` can pass | Hash-based | Repo count is public; gate enforced by zkTLS proof not self-reported data |
| 04 | `proof_of_contributor` | Prove you contributed to a specific GitHub repo without revealing your username | Commitment-based only | Username is **never** revealed on-chain — committed in ZK. Only the Aztec address and repo URL hash are public |

---

## Architecture

Each contract follows the Primus zkTLS Aztec pattern:

```
[off-chain]  Primus TLS session → attestation (pubkey, hash, sig, responseResolves)
                                       ↓
[private fn]  verify_attestation_*()  ← ZK proof of HTTPS response contents
              + business logic checks (price parsing, username match, length check)
                                       ↓  enqueue
[public fn]   URL hash check + state update + event emit
```

**Hash-based** attestation: response content is hashed and verified. Content may be revealed on-chain (acceptable for public data like prices, repo counts).

**Commitment-based** attestation: response content is Pedersen-committed. Content stays private in the ZK proof — only commitments are public.

---

## Contract Details

### 01 · Price Threshold Verifier

- **Use case**: Decentralized prediction market settlement using CoinGecko price data
- **Flow**: Prover fetches BTC/ETH price via Primus zkTLS → `verify_hash` parses ASCII price string into `u64` cents → `settle_with_price` checks threshold, marks settled, emits `SettlementEvent`
- **Settlement**: One-shot — market can only be settled once (`settled: PublicMutable<bool>`)
- **Admin functions**: `update_threshold`, `update_allowed_url_hashes`
- **Helper**: `parse_price_cents("67234.56") → 6723456`

### 02 · GitHub Identity Verifier

- **Use case**: Permanent, verifiable Aztec ↔ GitHub identity link
- **Flow (hash)**: `verify_hash` checks `contents[0] == github_username` + `contents[1] == github_id` → `check_urls_emit_identity_event`
- **Flow (comm)**: `verify_comm` checks `msgs_per_group[0..1]` match claimed values → `check_values_emit_identity_event` (also checks stored H)
- **Event**: `IdentityLinkedEvent` records `aztec_address`, `github_id_hash` (pseudonymous), `id`
- **Counter**: `registration_count` tracks total linked identities

### 03 · Contributor Gate

- **Use case**: Reputation-gated access — require a minimum GitHub activity level
- **Flow**: `verify_hash` parses `contents[0]` as `u64` repos count → `register_verified_contributor` asserts `repos_count >= min_repos_required`, increments `verified_count`
- **Gated function**: `perform_gated_action(action_data: Field)` — see TODO comment for production note check integration
- **Admin functions**: `update_min_repos`, `update_allowed_url_hashes`
- **Helper**: `parse_uint("42") → 42`

### 04 · Proof of Contributor

- **Use case**: Anonymous proof of GitHub repo contribution
- **Flow**: `verify_comm` asserts `msgs_per_group[0].len() >= expected_username_len` (non-empty username, but never revealed) → `emit_contributor_proof` checks H + URL hashes, increments `proof_count`
- **Privacy**: `contributor_login` is Pedersen-committed; only `repo_url_hash` (hash of contributors API URL) is emitted publicly
- **Event**: `ContributorProvenEvent { aztec_address, repo_url_hash, proof_id }`

---

## Deployment

**Deploy on Aztec Alpha mainnet** after bridging fee juice (AZTEC) to your account.

```bash
# Compile a contract
cd 01_price-threshold
nargo check

# Deploy via Aztec.js (TypeScript SDK)
# See: https://docs.aztec.network/developers/tutorials/codealong/contract_tutorials/counter
```

Required constructor parameters per contract:

| Contract | Constructor params |
|---|---|
| `price_threshold_verifier` | `admin`, `allowed_url_hashes: [Field; 3]`, `threshold_cents: u64`, `require_above: bool` |
| `github_identity_verifier` | `admin`, `allowed_url_hashes: [Field; 3]`, `H: EmbeddedCurvePoint` |
| `contributor_gate` | `admin`, `allowed_url_hashes: [Field; 3]`, `min_repos_required: u64` |
| `proof_of_contributor` | `admin`, `allowed_url_hashes: [Field; 3]`, `H: EmbeddedCurvePoint` |

**Getting `allowed_url_hashes`**: Use the Primus attestation SDK (`aztec-attestation-sdk/`) to Poseidon2-hash your target URLs.

**Getting `H`**: The commitment base point is provided by the Primus zkTLS prover SDK — it's a fixed public parameter for the commitment scheme.

---

## Project Structure

```
aztec-zktls/
├── 01_price-threshold/      ← prediction market settlement
│   ├── Nargo.toml
│   └── src/main.nr
├── 02_github-identity/      ← Aztec ↔ GitHub identity link
│   ├── Nargo.toml
│   └── src/main.nr
├── 03_contributor-gate/     ← repo-count gated access control
│   ├── Nargo.toml
│   └── src/main.nr
├── 04_proof-of-contributor/ ← anonymous contribution proof
│   ├── Nargo.toml
│   └── src/main.nr
└── zktls-verification-noir/ ← upstream verifier library (HashCloak)
    ├── att_verifier_lib/    ← verify_attestation_comm / verify_attestation_hashing
    └── example/github_example/  ← reference implementation
```

---

## Dependencies

- **Aztec**: `4.2.0-aztecnr-rc.2` — [AztecProtocol/aztec-packages](https://github.com/AztecProtocol/aztec-packages)
- **att_verifier_lib**: local path → `../zktls-verification-noir/att_verifier_lib`
- **Upstream verifier**: [hashcloak/zktls-verification-noir](https://github.com/hashcloak/zktls-verification-noir) (Primus Labs + HashCloak collaboration)

---

## References

- [Primus Labs](https://primuslabs.xyz/) — zkTLS attestation infrastructure
- [HashCloak](https://hashcloak.com/) — Noir ZK library authors
- [Aztec Docs](https://docs.aztec.network/) — developer reference
- [Noir Lang](https://noir-lang.org/) — ZK circuit language
