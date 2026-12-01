package com.humanchain.chain;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Field;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class BlockchainValidationTest {

    private static final int DIFFICULTY = 2;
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
        Block fake = new Block(1, 1L, blocks.get(0).getHash(), List.of("falso"));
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
}