# HumanChain

**Privacy-preserving proof-of-personhood registry on a blockchain**  
*Course: Cryptography and Security · Java 21 (LTS) · Maven · JUnit 5*

HumanChain is a local Java simulation that allows a person to prove to any application: *"I am a verified human and I am unique inside this application"*, without revealing who they are, without placing personal data on the blockchain, and without allowing the credential issuer to trace issued credentials back to real identities.

---

## Quick Start

### Prerequisites
- **Java 21 (LTS)** (or newer JDK compatible with `--release 21`)
- **Maven 3.8+**

### Run All Automated Tests
```bash
mvn test
```

### Run the Complete End-to-End Demonstration (One Command)
```bash
mvn exec:java -Dexec.args="--demo"
```
This runs the full lifecycle automatically:
1. Blockchain audit, block listing, integrity validation, Merkle inclusion proof, and Proof-of-Work benchmark
2. Blind credential issuance with fictional citizen documents (`demo-issuer`)
3. Local wallet secret generation, credential-gated registration, and encrypted file storage (`demo-wallet`)
4. Registration and authentication across two independent applications with unlinkable nullifiers and `Ed25519` challenge-response (`demo-app`)
5. Security attack demonstrations (`demo-attacks`: Sybil, replay, chain tampering, forged credentials, malicious issuer, and credential selling analysis)
6. Scalability metrics for `10`, `100`, `1,000`, and `10,000` humans (`demo-metrics`)
7. Anonymous revocation and `2-of-3` multi-issuer quorum (`demo-extras`)

### Launch the Interactive Explorer CLI
```bash
mvn exec:java
```
Type `help` inside the prompt to inspect available commands (`list`, `block <index>`, `stats`, `validate`, `add <commitment>`, `mine`, `proof <commitment>`, `benchmark [max]`, `demo-issuer`, `demo-wallet`, `demo-app`, `demo-attacks`, `demo-metrics [max]`, `demo-extras`, `exit`).

---

## Core Design Principles

1. **No personal data on-chain:** The blockchain stores only cryptographic commitments (`SHA-256` digests) and Merkle roots — never names, document numbers, or encrypted PII.
2. **Issuer unlinkability:** Blind RSA signatures ensure the issuer validates *someone* without ever seeing the commitment it signs.
3. **Cross-app unlinkability goals:** Users derive distinct, domain-separated nullifiers and distinct `Ed25519` key pairs per application (see the honest non-ZK limitation note below).
4. **One credential, one account per app:** Duplicate documents are blocked at the issuer, duplicate commitments are blocked on-chain, and duplicate nullifiers/commitments are blocked per application.
5. **Tamper evidence:** Any modification to a block, commitment, or Merkle root is detected during full-chain validation, identifying the exact invalid block index.
6. **Standard JDK cryptography:** All cryptographic operations rely on standard JDK APIs (`MessageDigest`, `SecureRandom`, `Signature`, `KeyPairGenerator`, `BigInteger`, `PBKDF2WithHmacSHA256`, `AES/GCM/NoPadding`) with zero external runtime dependencies. JUnit 5 is the only external dependency (test scope).

---

## End-to-End Protocol Flow

```mermaid
sequenceDiagram
    participant User as User Wallet
    participant Issuer as Credential Issuer
    participant Chain as HumanChain Blockchain
    participant AppA as Application A (Forum)
    participant AppB as Application B (Voting)

    User->>User: Generate secret, Ed25519 identity key & v2 commitment H(idPubKey, revokeHash)
    User->>Issuer: Present fictional ID + blinded commitment m' = H(c) * r^e mod n
    Issuer->>Issuer: Validate ID & reject duplicate doc hash
    Issuer-->>User: Return blind signature s' = (m')^d mod n
    User->>User: Unblind s = s' * r^-1 mod n
    User->>Chain: Submit (commitment, signedCredential)
    Chain->>Chain: Verify issuer signature, binding & uniqueness; store entry + signature & mine block
    AppA-->>User: Issue single-use 32-byte registration nonce
    User->>AppA: Send (commitment, Merkle proof, nullifier_A, appPubKey_A, idPubKey, revokeHash, ownershipSig)
    AppA->>Chain: Verify commitment recomputation, ownershipSig, Merkle proof & revocation status
    AppA-->>User: Issue single-use 32-byte login nonce
    User-->>AppA: Return Ed25519 signature over (appId, nullifier_A, nonce)
    User->>AppB: Repeat with unlinkable nullifier_B and distinct Ed25519 pubKey_B
```

---

## Why Each Cryptographic Primitive Was Chosen

| Primitive | Where Used | Why It Was Chosen |
|---|---|---|
| **SHA-256** (`MessageDigest`) | Block chaining, document dedup hashes, v2 commitments, nullifiers, revocation proofs | Deterministic, collision-resistant, preimage-resistant, and natively supported in the JDK. Commitment format `SHA-256("humanchain:commitment:v2:" \|\| len(idPubKey) \|\| idPubKey \|\| revocationHash)` binds both proof of possession and authenticated revocation into every on-chain commitment. |
| **Constant-time comparison** (`MessageDigest.isEqual`) | Signature verification, credential-to-commitment binding, challenge checks, revocation checks | Mitigates timing side-channel leaks when comparing sensitive digests or verification results. |
| **Merkle Tree** | Block commitment summary & membership proofs | Summarizes $N$ commitments in a single 32-byte root inside the block header and enables logarithmic $O(\log N)$ inclusion proofs verified solely against the published root. |
| **Proof of Work** | Block creation & tampering cost demonstration | Makes rewriting historical blocks computationally expensive; configurable difficulty enables reproducible benchmarking. |
| **RSA Blind Signatures (Chaum)** | Issuer credential signing | Breaks the link between the identity verified by the issuer and the final commitment published on-chain. *(Pedagogical note below.)* |
| **Ed25519** (`Signature`) | Per-application challenge-response authentication | Modern, deterministic, fast elliptic-curve signature scheme built into the JDK; avoids password transmission and replay risks when combined with single-use nonces. |
| **PBKDF2-HMAC-SHA256 + AES-256-GCM** | Encrypted local wallet file (`HUMANCHAIN-WALLET-V2`) | Derives a 256-bit key with a random 16-byte salt and 210,000 iterations, then provides authenticated encryption (12-byte random IV, 128-bit GCM tag, header metadata bound via AAD) persisting the master secret, Ed25519 identity key pair, issuer credential, and all per-application Ed25519 key pairs. |
| **CSPRNG** (`SecureRandom`) | Secrets, RSA blinding factors, nonces, salts, IVs, Ed25519 keys | Ensures cryptographic unpredictability across all sensitive random values. |

---

## Project Architecture

| Package | Key Classes | Responsibility |
|---|---|---|
| `com.humanchain.util` | `Hashing` | SHA-256 helpers (hex/bytes) and constant-time equality checks. |
| `com.humanchain.chain` | `Block`, `Blockchain`, `MerkleTree`, `MerkleStep`, `MerkleInclusionProof`, `ProofOfWork`, `ValidationResult`, `RevocationRegistry`, `ChainTamperer`, `InvalidCredentialException`, `DuplicateCommitmentException` | Block creation, genesis block, PoW mining and benchmarking, full-chain integrity audit, domain-separated Merkle trees and logarithmic proofs, credential-gated and quorum-gated registration, anonymous revocation registry, and isolated tampering helper for demonstrations. |
| `com.humanchain.issuer` | `SimulatedDocument`, `DocumentRegistry`, `CredentialIssuer`, `RsaBlindSignature`, `RsaPublicKey`, `RsaPrivateKey`, `SignedCredential`, `CredentialVerifier`, `MultiIssuerRegistry`, `InvalidDocumentException`, `DuplicateCredentialException` | Fictional citizen document database (zero real data), duplicate-issuance prevention, Chaum RSA blind signatures, application-side credential verification, and `k-of-n` multi-issuer quorum registry. |
| `com.humanchain.wallet` | `UserWallet`, `WalletStorage`, `WalletStorageException` | Local 256-bit secret generation, commitment derivation, blinded credential handling, per-app nullifier and `Ed25519` key generation, challenge signing, anonymous revocation sub-secret derivation, in-memory secret wiping (`destroy()`), and password-encrypted disk persistence. |
| `com.humanchain.app` | `HumanChainApp`, `RegistrationRequest`, `RegisteredAccount`, `AuthChallenge`, `AuthResponse`, `DuplicateNullifierException`, `MembershipProofException` | Application verifier enforcing Merkle membership against published block roots, one account per human, revocation checks (optional), and single-use `Ed25519` challenge-response authentication with challenge expiry. |
| `com.humanchain.security` | `AttackReport`, `AttackDemonstrations` | Executable attack simulations (Sybil, replay, chain tampering, forged/reused credentials, malicious issuer) and documented credential-selling analysis. |
| `com.humanchain.metrics` | `PerformanceMetrics` | Scalability benchmark across 10, 100, 1,000, and 10,000 humans (registration time, block size, Merkle proof size, verification time). |
| `com.humanchain.demo` | `ExplorerCLI`, `Main` | Interactive CLI explorer and automated full-scenario `--demo` runner. |

---

## Pedagogical Notes & Honest Limitations

### 1. Pedagogical Blind RSA Implementation (`RsaBlindSignature`)
To demonstrate David Chaum's blind signature mechanism directly using the JDK's `BigInteger`, `RsaBlindSignature` performs textbook modular exponentiation with **SHA-256 domain-separated hashing before blinding** (no PSS/OAEP padding). RSA-2048 key pairs are generated via `KeyPairGenerator` and blinding factors via `SecureRandom`.  
In production, textbook RSA must be replaced with a standardized scheme such as **RFC 9474 (RSA Blind Signatures with PSS)**.

### 2. Issuer Duplicate-Detection Privacy Trade-Off (`CredentialIssuer`)
To prevent the same person from requesting multiple credentials without keeping names or plaintext document numbers in the issuance log, the issuer stores only `SHA-256("doc-id:" + normalizedDocumentNumber)`.  
**Residual risk:** Because real-world document numbers have relatively low entropy and predictable formats, an attacker who obtains `issuedDocumentHashes` could test offline whether a known document number requested a credential (still without linking it to any on-chain commitment or app account). In production, use an HMAC with a secret key stored in an HSM/KMS.

### 3. Non-Zero-Knowledge Prototype Limitation (`HumanChainApp`)
Full zero-knowledge proof systems (e.g., *Semaphore*) are outside the scope of a pure-JDK implementation. Therefore, the application verifies the Merkle inclusion proof directly against the submitted `commitment`.  
- **Implication:** While nullifiers and `Ed25519` public keys are distinct and unlinkable per application, two **colluding** applications sharing databases could correlate the same human via `commitment`.
- **Nullifier integrity mitigation:** Because an application cannot prove in ZK that `nullifier == H(secret || appId)`, it also enforces uniqueness on `commitment` locally inside each app.

### 4. Single-Node Simulation & Trust Boundaries
- There is no real P2P network or distributed consensus; an attacker with sufficient offline compute in an isolated single-node environment could rewrite an entire PoW chain.
- In single-issuer mode, a dishonest issuer can mint credentials for bots (demonstrated in `demo-attacks`), although blind signing prevents it from linking credentials to humans. Multi-issuer `k-of-n` quorum mode (`MultiIssuerRegistry`) reduces this risk.
- Pure cryptography cannot stop a willing human from selling their secret or acting as a signing oracle.

---

## Detailed Documentation

- [docs/THREAT_ANALYSIS.md](docs/THREAT_ANALYSIS.md) — Attack demonstration results, credential-selling analysis, and full threat matrix (impact, mitigation, residual risk).
- [docs/CRITICAL_ANALYSIS.md](docs/CRITICAL_ANALYSIS.md) — Central server vs. blockchain comparison, honest verdict (*"Did we really need a blockchain?"*), scalability metrics for 10 to 10,000 humans, and state-of-the-art comparison with cited sources.
- [docs/ADVANCED_TOPICS.md](docs/ADVANCED_TOPICS.md) — Anonymous revocation design, zero-knowledge proofs (*Semaphore*), quantum threat analysis (*Shor*, *Grover*, NIST FIPS 203/204/205), and multi-issuer `k-of-n` quorum architecture.

---

## Key References

1. World Network, *World Portal & Whitepaper Documentation*: https://world.org
2. Privacy & Scaling Explorations (PSE), *Semaphore Protocol Documentation*: https://docs.semaphore.pse.dev
3. Kleros, *Proof of Humanity Documentation*: https://docs.kleros.io/
4. BrightID & Aura, *Human Trust Infrastructure Documentation*: https://aura.brightid.org
5. Borge, M. et al. (2017), *Proof-of-Personhood: Redemocratizing Permissionless Cryptocurrencies*, IEEE EuroS&PW.
6. Chaum, D. (1983), *Blind Signatures for Untraceable Payments*, Advances in Cryptology — Crypto '82.
7. Denis, F., Jacobs, F., & Wood, C. A. (2023), *RFC 9474: RSA Blind Signatures*, IRTF/IETF: https://www.rfc-editor.org/rfc/rfc9474
8. NIST (2024), *Post-Quantum Cryptography Standards (FIPS 203, FIPS 204, FIPS 205)*: https://www.nist.gov/pqc
