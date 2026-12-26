package com.humanchain.chain;

import com.humanchain.issuer.CredentialIssuer;
import com.humanchain.issuer.DocumentRegistry;
import com.humanchain.issuer.RsaBlindSignature;
import com.humanchain.issuer.SignedCredential;
import com.humanchain.issuer.SimulatedDocument;
import com.humanchain.wallet.UserWallet;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.math.BigInteger;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BlockchainValidationTest {

    private static final int DIFFICULTY = 2;
    private static final LocalDate TODAY = LocalDate.of(2026, 12, 1);
    private static final Clock FIXED_CLOCK = Clock.fixed(
            Instant.parse("2026-12-01T12:00:00Z"), ZoneOffset.UTC);

    private Blockchain blockchain;

    @BeforeEach
    void setUp() {
        blockchain = new Blockchain(DIFFICULTY);
        for (String c : List.of("a", "b", "c")) {
            blockchain.addCommitment(c);
            blockchain.mineBlock();
        }
    }

    @Test
    void freshAndFilledChainsAreValid() {
        assertTrue(new Blockchain(DIFFICULTY).validate().valid());
        assertTrue(blockchain.validate().valid());
    }

    @Test
    void tamperedStoredHashIsDetectedAtThatBlock() throws Exception {
        Block block = blockchain.getBlock(1);
        Field hash = Block.class.getDeclaredField("hash");
        hash.setAccessible(true);
        hash.set(block, "f".repeat(64));

        ValidationResult result = blockchain.validate();
        assertFalse(result.valid());
        assertEquals(1, result.invalidBlockIndex());
    }

    @Test
    void changedNonceBreaksProofOfWork() {
        Block block = blockchain.getBlock(1);
        do {
            block.incrementNonce();
        } while (ProofOfWork.meetsDifficulty(block.getHash(), DIFFICULTY));

        ValidationResult result = blockchain.validate();
        assertFalse(result.valid());
        assertEquals(1, result.invalidBlockIndex());
    }

    @Test
    void replacingABlockWithAFullyMinedFakeBreaksTheNextLink() {
        List<Block> blocks = blockchain.blocksForTesting();
        Block fake = new Block(1, 1L, blocks.get(0).getHash(), List.of("fake"));
        ProofOfWork.mine(fake, DIFFICULTY);
        blocks.set(1, fake);

        ValidationResult result = blockchain.validate();
        assertFalse(result.valid());
        assertEquals(2, result.invalidBlockIndex());
    }

    @Test
    void alteredGenesisIsDetected() {
        List<Block> blocks = blockchain.blocksForTesting();
        Block fakeGenesis = new Block(0, 0L, "1".repeat(64), List.of());
        ProofOfWork.mine(fakeGenesis, DIFFICULTY);
        blocks.set(0, fakeGenesis);

        ValidationResult result = blockchain.validate();
        assertFalse(result.valid());
        assertEquals(0, result.invalidBlockIndex());
    }

    @Test
    void duplicateCommitmentsWithinABlockOrAcrossBlocksAreRejectedByValidate() {
        // Duplicate last commitment in an odd-sized block (classic CVE-2012-2459-style check)
        Blockchain dupInBlockChain = new Blockchain(1);
        Block dupBlock = new Block(1, 100L, dupInBlockChain.getBlock(0).getHash(),
                List.of("h1", "h2", "h3", "h3"));
        ProofOfWork.mine(dupBlock, 1);
        dupInBlockChain.blocksForTesting().add(dupBlock);

        ValidationResult res1 = dupInBlockChain.validate();
        assertFalse(res1.valid());
        assertEquals(1, res1.invalidBlockIndex());
        assertTrue(res1.reason().toLowerCase().contains("duplicate"));

        // Duplicate commitment appearing in a later block
        Blockchain dupAcrossChain = new Blockchain(1);
        dupAcrossChain.addCommitment("h1");
        dupAcrossChain.mineBlock();
        Block block2 = new Block(2, 200L, dupAcrossChain.getBlock(1).getHash(), List.of("h1"));
        ProofOfWork.mine(block2, 1);
        dupAcrossChain.blocksForTesting().add(block2);

        ValidationResult res2 = dupAcrossChain.validate();
        assertFalse(res2.valid());
        assertEquals(2, res2.invalidBlockIndex());
        assertTrue(res2.reason().toLowerCase().contains("duplicate"));
    }

    @Test
    void blockContainingUncredentialedOrInvalidIssuerEntryIsRejectedByValidate() {
        DocumentRegistry registry = new DocumentRegistry();
        SimulatedDocument alice = new SimulatedDocument("Alice Fictional", "PT-SIM-777", TODAY.plusYears(2));
        registry.registerDocument(alice);
        CredentialIssuer issuer = new CredentialIssuer(registry, FIXED_CLOCK);
        Blockchain gatedChain = new Blockchain(1, issuer.getPublicKey());

        // Legitimate block passes validate()
        UserWallet aliceWallet = UserWallet.generate();
        RsaBlindSignature.BlindedRequest req = aliceWallet.createBlindedRequest(issuer.getPublicKey());
        BigInteger blindSig = issuer.issueBlindCredential(alice, req.blindedMessage());
        SignedCredential aliceCred = aliceWallet.receiveBlindSignature(blindSig, req, issuer.getPublicKey());
        aliceWallet.registerOn(gatedChain);
        gatedChain.mineBlock();
        assertTrue(gatedChain.validate().valid());

        // Injecting a fully mined block with a bot commitment lacking issuer signature fails audit
        Block uncredentialedBotBlock = new Block(
                2, System.currentTimeMillis(), gatedChain.getBlock(1).getHash(), List.of("bot-no-cred"));
        ProofOfWork.mine(uncredentialedBotBlock, 1);
        gatedChain.blocksForTesting().add(uncredentialedBotBlock);

        ValidationResult missingSigResult = gatedChain.validate();
        assertFalse(missingSigResult.valid());
        assertEquals(2, missingSigResult.invalidBlockIndex());
        assertTrue(missingSigResult.reason().toLowerCase().contains("missing"));

        // Replacing with a tampered RSA signature also fails audit
        SignedCredential tampered = new SignedCredential(
                "bot-bad-sig", aliceCred.signature().add(BigInteger.ONE));
        Block badSigBlock = Block.fromEntries(
                2, System.currentTimeMillis(), gatedChain.getBlock(1).getHash(),
                List.of(new CommitmentEntry("bot-bad-sig", List.of(tampered))));
        ProofOfWork.mine(badSigBlock, 1);
        gatedChain.blocksForTesting().set(2, badSigBlock);

        ValidationResult badSigResult = gatedChain.validate();
        assertFalse(badSigResult.valid());
        assertEquals(2, badSigResult.invalidBlockIndex());
        assertTrue(badSigResult.reason().toLowerCase().contains("invalid"));

        aliceWallet.destroy();
    }
}
