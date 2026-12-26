# Advanced Topics and Extensions — HumanChain

This document covers the two implemented extensions (**anonymous revocation** and **multi-issuer quorum**) and the two theoretical analyses (**zero-knowledge proofs via Semaphore** and **post-quantum readiness**).

---

## 1. Anonymous Credential Revocation (*Implemented*)

**Classes:** `com.humanchain.chain.RevocationRegistry`, `UserWallet.getRevocationHash()`, `UserWallet.revokeOn(...)`, and optional `RevocationRegistry` integration in `HumanChainApp`.

### Design
To let a user revoke a compromised credential **without contacting the issuer**, **without revealing personal identity**, and **without exposing the main wallet `secret`** (which could otherwise derive application nullifiers), the wallet embeds `revocationHash` directly inside the v2 commitment:

```text
revocationSecret = SHA-256("humanchain:revoke-secret:v1:" || secret)
revocationHash   = SHA-256("humanchain:revoke-hash:v1:"   || revocationSecret)
commitment       = SHA-256("humanchain:commitment:v2:"    || len(idPubKey) || idPubKey || revocationHash)
```

1. **No separate binding step:** Because `revocationHash` is committed directly inside `commitment`, there is no unauthenticated registration call an attacker could hijack.
2. **Self-revocation:** If the credential is compromised, the owner reveals `(commitment, identityPublicKey, revocationSecret)`. The registry recomputes `revocationHash` and `expectedCommitment`, verifies equality with `commitment` in constant time, and marks `commitment` as revoked.
3. **Application enforcement:** Any `HumanChainApp` connected to the `RevocationRegistry` immediately blocks new registrations (`MembershipProofException`), refuses new challenges (`IllegalStateException`), and rejects pending challenge responses (`verifyChallengeResponse(...) == false`) for that commitment.

### Security Properties and Trade-Offs
- **Issuer-free and identity-free:** Revocation never involves document numbers or the issuer.
- **Protects `secret` and nullifiers:** Because SHA-256 is preimage-resistant, publishing `revocationSecret` does not expose `secret` or allow computing nullifiers for other apps.
- **Third-party proof:** An attacker who only observes `commitment` on-chain cannot forge `revocationSecret` to revoke someone else's credential.
- **Compatibility:** Because `revocationSecret` is derived deterministically from `secret`, encrypted wallet files (`WalletStorage`) preserve revocation capability automatically.
- **Non-ZK visibility limitation:** In this non-ZK prototype, apps already see `commitment`, so revocation visibly marks that commitment across apps using the same registry. In ZK-based systems, revocation is typically handled via epoch Merkle tree updates or cryptographic accumulators.

---

## 2. Zero-Knowledge Proofs — The Semaphore Protocol (*Theoretical Analysis*)

In the current HumanChain prototype, verifying membership against a published Merkle root requires sending `commitment` in plaintext to the application. Although nullifiers and `Ed25519` public keys are unique per application, **two colluding applications that share logs could link the same human via `commitment`**.

### How Semaphore Eliminates Revealing the Commitment
In **Semaphore** [1], each user stores a private `identitySecret` and registers only `identityCommitment = H(identitySecret)` inside a Merkle tree (typically using an arithmetic-circuit-friendly hash such as *Poseidon*).

When interacting with an application (`scope = appId`), instead of revealing `commitment` or the Merkle path, the user generates a **zero-knowledge proof (ZK-SNARK)** locally proving all four statements simultaneously without exposing `identitySecret` or `identityCommitment`:

1. **Membership:** The user knows a valid Merkle path from a leaf `identityCommitment` to the publicly known group root;
2. **Ownership:** `identityCommitment == H(identitySecret)`;
3. **Correct nullifier:** `nullifier == H(scope, identitySecret)`;
4. **Signal binding:** The proof is cryptographically bound to the application message/signal (e.g., vote or challenge nonce) to prevent malleability or replay.

### Direct Comparison

| Property | HumanChain (non-ZK) | With Semaphore (ZK) |
|---|---|---|
| Reveals `commitment` to the app? | **Yes** | **No** |
| Can two colluding apps link the same human? | **Yes** (via `commitment`) | **No** (only independent nullifiers and proofs) |
| Mathematically proves `nullifier` derives from the committed `secret`? | **No** (mitigated locally by checking unique `commitment`) | **Yes** (enforced inside the ZK circuit) |
| Client-side computational cost | Very low (microseconds, SHA-256) | Higher (ZK proof generation on device) |
| Dependencies in pure Java | None (JDK only) | Requires ZK circuit/proving stack (e.g., Circom / snarkjs / Groth16) |

---

## 3. Quantum Threat and Post-Quantum Alternatives (*Theoretical Analysis*)

A cryptographically relevant quantum computer running **Shor's algorithm** breaks both **integer factorization** and **discrete logarithms** (over $\mathbb{Z}_p^*$ and elliptic curves) in polynomial time. By contrast, **Grover's algorithm** yields only a quadratic speedup for unstructured search.

### Impact on HumanChain Components

| Component | Current Primitive | Relevant Quantum Algorithm | Quantum Status | Recommended Post-Quantum Replacement |
|---|---|---|---|---|
| **Blind credential signing** | RSA-2048 (`BigInteger`) | **Shor** (factorization) | **Vulnerable** | Post-quantum blind signatures (lattice-based or hash-based schemes — active research/standardization; hybrid schemes as a transition path). |
| **Challenge-response authentication** | `Ed25519` (elliptic curve) | **Shor** (elliptic-curve discrete log) | **Vulnerable** | **ML-DSA** (**FIPS 204**, derived from *CRYSTALS-Dilithium*) [2], or **SLH-DSA** (**FIPS 205**, derived from *SPHINCS+*) [2] as a conservative hash-based fallback. |
| **Transport / key exchange (in real networked deployment)** | N/A (local simulation; typically TLS/ECDH) | **Shor** (discrete log) | **Vulnerable if ECDH/RSA** | **ML-KEM** (**FIPS 203**, derived from *CRYSTALS-Kyber*) [2]. |
| **Hashing, Merkle tree, PoW, nullifiers, revocation** | `SHA-256` | **Grover** (quadratic speedup) | **Safe with margin** (~128-bit preimage resistance; SHA-384/SHA-512 for extra margin) | Keep SHA-256 / SHA-384 (or SHA-3) — does not rely on factorization or elliptic curves. |
| **Encrypted wallet storage** | `AES-256-GCM` + `PBKDF2-HMAC-SHA256` | **Grover** | **Safe** (~128-bit effective key strength) | Keep AES-256-GCM (paired with a memory-hard KDF such as Argon2id in production). |

### NIST Post-Quantum Standards (August 2024)
NIST finalized its first three post-quantum standards [2]:
- **FIPS 203 (`ML-KEM`)** — module-lattice key-encapsulation mechanism for key establishment;
- **FIPS 204 (`ML-DSA`)** — module-lattice digital signature algorithm for general authentication;
- **FIPS 205 (`SLH-DSA`)** — stateless hash-based digital signature algorithm serving as a conservative backup independent of lattice assumptions.

---

## 4. Multiple Independent Issuers — *k-of-n* Quorum (*Implemented*)

**Classes:** `com.humanchain.issuer.MultiIssuerRegistry`, `Blockchain(int difficulty, MultiIssuerRegistry)`, and `Blockchain.registerCommitmentWithQuorum(String, List<SignedCredential>)`.

### How It Reduces Trust in a Single Issuer
Instead of trusting one issuer (the single point of failure demonstrated by the malicious-issuer attack `ATK-05`), the blockchain can require approvals from a **strict-majority `k-of-n` quorum** (`k > n / 2`, for example **2-of-3** or **3-of-4** independent issuers):
- Each issuer registers a unique identifier and unique public key (duplicates are rejected).
- Accepting a commitment requires at least $k$ valid signatures bound to that exact `commitment` from **$k$ distinct trusted issuers**.
- Replaying the same issuer's signature multiple times counts only once, and outsider signatures do not count toward the quorum.
- **Result:** A single compromised or dishonest issuer can no longer mint bot credentials unilaterally.

### Remaining Operational Challenges
- Key lifecycle management and rotation across independent issuers;
- Availability (if fewer than $k$ issuers are reachable, new humans cannot onboard);
- Privacy-preserving duplicate coordination across issuers (e.g., sharing keyed HMAC/blinded document tags rather than raw document numbers).

---

## References
1. Privacy & Scaling Explorations (PSE), *Semaphore Protocol Documentation*. https://docs.semaphore.pse.dev
2. National Institute of Standards and Technology (NIST), *Post-Quantum Cryptography Standards: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA)* (August 2024). https://www.nist.gov/pqc
