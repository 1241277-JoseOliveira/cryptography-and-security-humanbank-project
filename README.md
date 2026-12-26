# HumanChain

**A local proof-of-personhood prototype built for the Cryptography and Security course.**

HumanChain explores a practical question: can a person show an online service that they hold a verified human credential and have not already used it there, while keeping their civil identity off the public registry?

The prototype combines a fictional identity-document issuer, a password-encrypted wallet, a blockchain-style registry, a human-only forum, and a one-person-one-vote poll. It is an educational simulation. It does not connect to a real blockchain, use real identity documents, or provide production identity verification.

## Why this project exists

Bots can create many accounts and influence online discussions or polls. A common defence is to ask every service to collect a real identity. That can reduce some abuse, but it gives each service sensitive personal data and makes activity easy to connect to a person.

HumanChain investigates a different approach. A fictional issuer checks a document once and gives the wallet a blind-signed credential. The wallet can then register a cryptographic commitment and prove control of it to applications. Each application uses its own pseudonymous identifier. The goal is to make duplicate accounts harder while reducing how much identifying information each application receives.

The blockchain component is included to study public auditability: blocks link to earlier blocks, and Merkle roots let an auditor check that a commitment belongs to a block without downloading every entry. This project runs as a single local process, so its decentralization and consensus are simulated. A transparency log would likely be simpler for a real deployment with one operator.

## Run it

### Requirements

- Java 21 or a newer JDK that supports Java 21 source compatibility
- Maven 3.8 or newer

### Web application

In PowerShell, run:

```powershell
mvn compile exec:java '-Dexec.args=--ui'
```

Keep the terminal open while using the app. It starts five services on the local computer:

| Service | Address | Purpose |
|---|---|---|
| Wallet | <http://127.0.0.1:8080> | Create or unlock a wallet, request a credential, register, and revoke |
| Issuer | <http://127.0.0.1:8081> | Inspect the issuer's view of the latest blind-signature request |
| Registry | <http://127.0.0.1:8082> | Inspect blocks, validate the ledger, request inclusion proofs, and run attack demonstrations |
| Forum | <http://127.0.0.1:8083> | Sign in and publish a pseudonymous post |
| Voting | <http://127.0.0.1:8084> | Sign in and cast one vote |

All services bind to `127.0.0.1`. If startup reports that a port is already in use, stop the earlier HumanChain process with `Ctrl+C` in its terminal, then run the command again.

### Suggested first walkthrough

1. Open the wallet and create a password. Keep the **Wallet file ID** shown in the confirmation; it identifies the encrypted wallet file.
2. Select a fictional document and choose **Request credential**. This performs the blind-signature exchange immediately: the wallet blinds its credential message, the issuer signs the blinded value, and the wallet unblinds and verifies the signature.
3. Open the issuer page. It shows the fictional document and blinded value received by the issuer. The issuer does not receive the wallet's commitment.
4. Return to the wallet and choose **Register on HumanChain**. The wallet submits its commitment and signed credential. The local service mines a block immediately, so no separate waiting step is needed.
5. Choose **Continue to Forum** or **Continue to Voting**. The wallet asks for consent through that button, proves control of its commitment, and answers a one-use login challenge.
6. Publish in the forum or vote in the poll. Try voting again with the same account; the second vote should be refused.
7. Open the registry to inspect the chain and run the attack lab. With no wallet loaded and registered in the current process, some live attacks are reported as **PARTIAL** because the lab has no active wallet with which to make the attempt.
8. Use **Revoke my credential** in the wallet and try a protected forum or voting action. The service should reject the revoked account.

To reopen a wallet after restarting the process, use its Wallet file ID and password in the wallet page. Application sessions end when the Java process stops, so sign in to the forum and voting app again.

To reset the local data, unlock a wallet and use **Reset local data**. This checks the request origin and active wallet session, removes the persisted files, and replaces the in-memory issuer, ledger, apps, and sessions immediately. If a damaged snapshot prevents startup, run `mvn compile exec:java '-Dexec.args=--reset-data'` from the project directory to remove the local data before starting the UI again.

### How the web prototype is arranged

The five ports are separate browser entry points, not five independent server processes. One Java process starts five JDK `HttpServer` listeners. They use shared in-memory Java objects for the issuer, ledger, wallet instances, application accounts, and poll state; they do not call each other over HTTP. The browser sends each request to the corresponding local port. This keeps the course demo small, but it does not model service isolation or a production wallet running on a separate device.

The complete block data is saved in `data/chain.snapshot`: block index, timestamp, previous hash, nonce, commitments, issuer signatures, Merkle roots, and block hash. Startup restores those blocks and runs the normal chain audit instead of mining a replacement chain. `data/chain.entries` is checked against the restored blocks; missing or changed entries make startup fail instead of silently accepting a shortened ledger.

The browser's sign-in link opens a wallet review page. That page names the destination and lists the public commitment, Merkle proof, app-specific nullifier and key, identity public key, revocation hash, nonce, and ownership signature. The user must click **Approve and sign in** before the wallet creates the registration proof and signs a login challenge. Each application uses a differently named cookie; the server maps it to the app nullifier for the current process. The session ends when the process stops, while the registered account remains persisted.

### CLI and complete demonstration

```powershell
mvn compile exec:java
mvn compile exec:java '-Dexec.args=--demo'
```

The first command opens the interactive registry CLI. Type `help` to list its commands. The second runs the scripted demonstrations for issuance, wallet storage, app authentication, attacks, scalability, revocation, and multi-issuer quorum.

### Automated tests

```powershell
mvn test
```

## What the cryptography demonstrates

| Course concept | How HumanChain uses it |
|---|---|
| **Cryptographic hash and commitment** | SHA-256 produces a fixed-size commitment. The v2 commitment binds the identity public key and a revocation hash, while hiding the private key and wallet secret. A commitment is a binding value, not encryption. |
| **Public-key signatures** | RSA blind signatures let the issuer sign a blinded credential message. Ed25519 signatures prove wallet-key possession during app registration and answer login challenges. |
| **Blind signatures** | The issuer validates a fictional document and signs a blinded value without seeing the final commitment that appears in the registry. This reduces the issuer's ability to connect issuance to later app use. |
| **Merkle trees** | Each block stores a Merkle root over its commitments. A Merkle inclusion proof lets an app check that one commitment is included using a short authentication path. |
| **Hash-linked blocks and Proof of Work** | A block header includes the previous block hash. Mining searches for a hash meeting the configured difficulty. Rewriting data is detectable when the chain is audited. |
| **Nonces and replay protection** | The app issues a random, single-use challenge. A signature over the challenge proves possession of the app key and prevents reuse of an old login response. |
| **Domain separation and nullifiers** | The wallet derives a distinct nullifier for each application. It helps enforce one account per wallet per app without reusing the same app identifier. |
| **Authenticated encryption and password-based key derivation** | The wallet file uses PBKDF2-HMAC-SHA256 to derive an AES-256-GCM key. GCM detects changes to encrypted wallet data as well as hiding it. |
| **Threat modelling** | The attack lab and threat analysis examine commitment takeover, duplicate accounts, replay, ledger modification, forged credentials, and a dishonest issuer. |

## What is and is not guaranteed

| The prototype enforces | Partially addressed | Outside this prototype |
|---|---|---|
| App registration requires a valid membership proof and a signature from the identity key bound to the commitment. | Different apps use different nullifiers and authentication keys, but each app sees the same commitment in the membership proof. Colluding apps can correlate it. | Zero-knowledge proofs that hide the commitment from applications. Semaphore is discussed in the advanced analysis. |
| A wallet can revoke its credential by proving knowledge of the matching revocation secret. Applications connected to the revocation registry reject it. | A single trusted issuer can issue a credential to a bot. A strict-majority multi-issuer registry is available in the Java core. | Real identity verification, a network of independent validators, and production-grade operational security. |
| The chain audit checks block links, counts, Merkle roots, proof of work, duplicate commitments, and issuer signatures. | The web demo restores ledger entries and rebuilds the local chain on restart; it is not a distributed, independently replicated ledger. | Protection from an attacker who controls the only running node and can rewrite all local state. |
| The encrypted wallet file protects wallet secrets and private keys with a password-derived key. | The local demo stores the issuer's private key in `data/` without hardware-backed protection. The UI is a single Java process simulating separate services. | A hardened wallet application, hardware security modules, secure remote transport, or deployment to the public internet. |
| A second vote with the same app nullifier is rejected, including after app state is restored. | Nullifier correctness is not proven in zero knowledge; the Java service trusts the wallet's locally derived nullifier and also enforces commitment uniqueness. | Preventing a person from selling a credential or deliberately signing for another party. |

## Project map

| Area | Main code | Relevant tests |
|---|---|---|
| Commitments and hashing | `src/main/java/com/humanchain/util/CommitmentFormat.java`, `Hashing.java` | `src/test/java/com/humanchain/util/HashingTest.java` |
| Issuer and blind signatures | `src/main/java/com/humanchain/issuer/` | `src/test/java/com/humanchain/issuer/CredentialIssuanceTest.java` |
| Blockchain, Merkle proofs, and audit | `src/main/java/com/humanchain/chain/` | `src/test/java/com/humanchain/chain/` |
| Wallet and encrypted storage | `src/main/java/com/humanchain/wallet/` | `src/test/java/com/humanchain/wallet/WalletAndStorageTest.java` |
| Registration and authentication | `src/main/java/com/humanchain/app/` | `src/test/java/com/humanchain/app/ApplicationFlowTest.java` |
| Web services | `src/main/java/com/humanchain/web/HumanChainWeb.java` | Follow the manual walkthrough above |
| Attack demonstrations | `src/main/java/com/humanchain/security/` and `HumanChainWeb.java` | `src/test/java/com/humanchain/security/SecurityAttacksTest.java` |

Further reading: [Threat analysis](docs/THREAT_ANALYSIS.md), [critical analysis and scalability](docs/CRITICAL_ANALYSIS.md), and [revocation, zero-knowledge, and post-quantum topics](docs/ADVANCED_TOPICS.md).

## Cryptographic implementation note

The RSA blind-signature code is a pedagogical implementation using textbook RSA modular exponentiation after domain-separated SHA-256 hashing. It does not implement standardized padding and must not be used for production credentials. RFC 9474 specifies a standardized RSA blind-signature scheme. The rest of the cryptography uses standard Java APIs and has no external runtime dependencies; JUnit 5 is used for tests.
