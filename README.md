# HumanChain

**HumanChain** — Registo de prova de personalidade (*proof of personhood*) com preservação de privacidade sobre uma blockchain (UC de *Cryptography and Security*).

## Arquitetura Atual (Épico A + Épico B)

- `com.humanchain.util`
  - `Hashing`: SHA-256 (`MessageDigest`), conversão hexadecimal e comparação em tempo constante (`MessageDigest.isEqual`).
- `com.humanchain.chain` (**Épico A**)
  - `Block`: bloco imutável nos dados (`index`, `timestamp`, `previousHash`, `commitments`, `merkleRoot`) com `nonce` e `hash` para Proof of Work.
  - `MerkleTree`, `MerkleStep`, `MerkleInclusionProof`: construção da árvore de Merkle com separação de domínio (`leaf:` / `node:`), cálculo da raiz e geração/verificação de provas de inclusão logarítmicas ($O(\log N)$).
  - `ProofOfWork`: mineração com dificuldade parametrizável e medição de tempo médio de mineração (`benchmark`).
  - `Blockchain`, `ValidationResult`: criação do bloco génese, fila `pending`, mineração de novos blocos, auditoria completa da cadeia e verificação de provas de inclusão.
- `com.humanchain.issuer` (**Épico B**)
  - `SimulatedDocument`, `DocumentRegistry`: base de documentos fictícios (sem dados reais).
  - `CredentialIssuer`: valida o documento fictício, impede dupla emissão por pessoa e assina cegamente.
  - `RsaBlindSignature`: assinatura cega RSA (Chaum).
  - `SignedCredential`, `CredentialVerifier`: verificação pela aplicação de que a credencial foi assinada pelo emissor esperado.
- `com.humanchain.demo`
  - `ExplorerCLI`, `Main`: explorador interativo em linha de comandos e demonstração automática (`--demo`).

## Notas Criptográficas e de Privacidade

### Implementação Pedagógica: Assinatura Cega RSA (`RsaBlindSignature`)
Conforme especificado no enunciado (**US-09**), a assinatura cega RSA é implementada **para fins pedagógicos** com `BigInteger` (exponenciação modular RSA sem padding PSS/OAEP), aplicando **SHA-256 com prefixo de domínio** à credencial antes do ofuscamento:
1. O utilizador gera $r \in \mathbb{Z}_n^*$ com `SecureRandom` e envia $m' = H(\text{credencial}) \cdot r^e \bmod n$.
2. O emissor assina sem ver o conteúdo: $s' = (m')^d \bmod n$.
3. O utilizador remove o ofuscamento: $s = s' \cdot r^{-1} \bmod n$.
4. Os pares de chaves RSA (2048 bits) são gerados via `KeyPairGenerator` padrão do JDK.

Em produção, deve substituir-se RSA sem padding por um esquema normalizado como **RFC 9474 (RSA Blind Signatures com PSS)**.

### Impacto na Privacidade do Registo do Emissor (`CredentialIssuer`, US-08)
Para impedir que a mesma pessoa obtenha várias credenciais sem guardar nome, validade ou número de documento em claro no histórico de emissões, o emissor armazena apenas o hash `SHA-256("doc-id:" + numeroNormalizado)` em `issuedDocumentHashes`.

**Limitação / Impacto residual:** Como números de documentos têm baixa entropia e formato previsível, um atacante que aceda a `issuedDocumentHashes` e conheça (ou enumere) o número de documento de um cidadão consegue testar *offline* se esse cidadão já pediu uma credencial. Ainda assim, devido à assinatura cega, nem o atacante nem o emissor conseguem ligar esse pedido a qualquer credencial final ou compromisso na blockchain. Em produção, esta lista deve usar HMAC com chave secreta guardada em HSM/KMS (ou protocolo anónimo adicional).

## Como Compilar, Testar e Executar

```bash
mvn test
mvn exec:java
mvn exec:java -Dexec.args="--demo"
```

