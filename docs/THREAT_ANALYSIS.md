# Security and Threat Analysis — HumanChain

This document complements the executable attack demonstrations in `com.humanchain.security.AttackDemonstrations` (run via `mvn exec:java -Dexec.args="--demo"` or the `demo-attacks` CLI command). It covers executed attacks (`ATK-01` to `ATK-05`), a documented analysis of credential selling (`ATK-06`), and a consolidated threat matrix.

---

## 1. Summary of Attack Demonstrations

| ID | Attack | Blocked? | Observed Behavior & Protection |
|---|---|---|---|
| **ATK-01** | Sybil attack (duplicate document & secret) | **Yes** | The issuer rejects a second request for the same document (`SHA-256("doc-id:" + normalizedNumber)`), the blockchain rejects duplicate commitments, and the application enforces unique nullifiers and commitments per account. |
| **ATK-02** | Replay attack (reused auth response) | **Yes** | Single-use 32-byte random nonces are removed from pending state upon verification. Canonical `Ed25519` signatures bind domain prefix, `appId`, `nullifier`, and `nonce`, blocking replay on both the same app and other apps. |
| **ATK-03** | Chain tampering attack | **Yes (without full PoW rewrite)** | Any unmined edit fails validation immediately at block `#1`. Re-mining only block `#1` breaks `previousHash` at block `#2`. Rewriting history requires redoing Proof of Work for every subsequent block. *(Honest limitation: in an isolated single-node simulation without distributed consensus, an attacker willing to pay the full PoW cost can produce a locally valid fork.)* |
| **ATK-04** | Forged or reused credential | **Yes** | Tampered RSA signatures, signatures from untrusted issuers, and valid credentials bound to a different commitment are all rejected via RSA verification and constant-time comparison of `commitment == credential.payload()`. |
| **ATK-05** | Malicious issuer | **Partially** | **Not blocked in single-issuer mode:** a dishonest issuer holding the signing key can fabricate valid credentials for bots, which the blockchain accepts. **Blocked:** RSA blind signatures still prevent the issuer from linking issued credentials to real identities. **Mitigations:** `k-of-n` multi-issuer quorum (`MultiIssuerRegistry`), auditable issuance caps, and public transparency logs. |

---

## 2. Credential Selling and Delegation (`ATK-06` — Documented Analysis)

### Scenario
A genuinely verified human obtains a valid credential, generates a 256-bit wallet secret, and voluntarily transfers:
1. **The raw secret** (or the encrypted wallet file together with its password) to a bot operator; or
2. **Delegated signing access (*signing oracle*)**, signing `Ed25519` challenge-response requests on behalf of a bot without handing over the raw secret.

### Why Cryptography Alone Cannot Prevent It
HumanChain proves **uniqueness at issuance** (*"this credential was issued once to a real human"*), but it cannot prove **who is physically operating the client** during each interaction. When a legitimate owner voluntarily cooperates with a bot operator, delegated use is cryptographically indistinguishable from honest use.

### Limits and Practical Mitigations
- **Hardware-bound keys (TPM / Secure Enclave):** Raise the barrier to copying the raw secret, but do not stop the owner from operating the device as a remote signing proxy, and can hurt portability and privacy.
- **Periodic re-verification or liveness checks:** Increase the recurring cost of reselling accounts, at the expense of usability and privacy.
- **Anonymous revocation (`RevocationRegistry`):** Effective when a secret is *stolen* and the victim reports/revokes it, but does not stop consensual sales where the seller has no incentive to revoke.
- **Rate-limiting and economic disincentives:** Reduce the profit margin of selling identities within specific applications (e.g., voting or forums) without sacrificing anonymity.

---

## 3. Threat Matrix

| Threat | Impact | Implemented Mitigation | Residual Risk |
|---|---|---|---|
| **Sybil via duplicate document or secret (`ATK-01`)** | High — enables multiple accounts/votes per person. | Document-number hash dedup at issuer, unique commitments on-chain, and unique nullifiers/commitments per application. | **Medium** — does not block forged/colluding issuers or consensual credential resale. |
| **Replay attack (`ATK-02`)** | High — unauthorized access to existing user accounts. | Single-use 32-byte CSPRNG nonces with TTL expiration and canonical `Ed25519` signatures binding `appId`, `nullifier`, and `nonce`. | **Low** — requires compromising the user's private key or intercepting/relaying in real time before nonce consumption. |
| **Blockchain history tampering (`ATK-03`)** | High — silent insertion, removal, or modification of commitments. | SHA-256 hash chaining, per-block Merkle root, full auditor validation identifying the exact failing block, and configurable Proof of Work. | **Medium (local simulation)** — without a real P2P network, distributed consensus, and external checkpoints, a local attacker with sufficient compute can recalculate the entire chain. |
| **Forged or reused credential (`ATK-04`)** | High — unverified bot commitments entering the registry. | RSA verification against trusted issuer public key(s) and constant-time payload binding (`commitment == credential.payload()`). | **Low** — depends on protecting the issuer private key and replacing textbook RSA in production (see below). |
| **Malicious issuer (`ATK-05`)** | Critical — mass issuance of credentials for bots. | Blind RSA protects user unlinkability; optional `k-of-n` multi-issuer quorum (`MultiIssuerRegistry`) removes single-issuer control. | **High (single-issuer mode) / Low–Medium (`k-of-n` mode)** — quorum security depends on issuer independence and key protection. |
| **Credential selling / delegation (`ATK-06`)** | Medium–High — black market for verified human identities. | Explicitly documented; anonymous revocation helps recover from theft, not consensual resale. | **High** — inherent socio-technical limitation of portable proof-of-personhood credentials. |
| **Stolen wallet file** | High — theft of user secret and identity. | Encrypted storage via `PBKDF2WithHmacSHA256` (16-byte random salt, 210,000 iterations) and `AES-256-GCM` (12-byte IV, 128-bit tag, authenticated header metadata via AAD); in-memory buffer clearing. | **Low–Medium** — susceptible to offline brute force if the user chooses a weak password. |
| **Cross-app correlation by colluding apps (non-ZK)** | Medium — privacy loss across independent services. | Separate per-app nullifiers and distinct per-app `Ed25519` key pairs. | **Medium–High (without ZK)** — Merkle verification reveals `commitment`; colluding apps could correlate users through it (see `docs/ADVANCED_TOPICS.md`). |
| **Offline enumeration of `issuedDocumentHashes`** | Medium — lets an attacker check whether a known citizen requested a credential. | Stores only `SHA-256("doc-id:" + normalizedNumber)` with no name, expiry, or link to any credential. | **Medium** — low-entropy document numbers allow guessing; production should use HMAC with an HSM/KMS secret key. |
| **Textbook RSA without PSS padding** | Medium (if misused in production) — lacks standardized padding guarantees. | Domain-separated SHA-256 hashing prior to blinding; explicitly documented as pedagogical. | **Medium (production only)** — migrate to RFC 9474 (RSA Blind Signatures with PSS) for real deployments. |
| **Future quantum adversaries** | High (long-term) — Shor's algorithm breaks RSA and `Ed25519`. | SHA-256 and AES-256 retain strong effective margins against Grover's algorithm. | **High (long-term)** — migrate asymmetric signatures to post-quantum standards (see `docs/ADVANCED_TOPICS.md`). |
