package com.humanchain.chain;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MerkleTreeTest {

    @Test
    void alteringACommitmentChangesMerkleRoot() {
        List<String> original = List.of("c1", "c2", "c3", "c4");
        List<String> altered = List.of("c1", "c2-tampered", "c3", "c4");

        assertNotEquals(MerkleTree.computeRoot(original), MerkleTree.computeRoot(altered));
    }

    @Test
    void proofHasLogarithmicSizeAndVerifiesSolelyWithRoot() {
        for (int size : List.of(1, 2, 3, 5, 8, 16)) {
            List<String> leaves = new ArrayList<>();
            for (int i = 0; i < size; i++) {
                leaves.add("commitment-" + i);
            }
            String root = MerkleTree.computeRoot(leaves);
            int expectedSteps = size == 1 ? 0 : (int) Math.ceil(Math.log(size) / Math.log(2));

            for (int targetIdx = 0; targetIdx < size; targetIdx++) {
                List<MerkleStep> proof = MerkleTree.generateProof(leaves, targetIdx);
                assertEquals(expectedSteps, proof.size());
                assertTrue(MerkleTree.verifyProof(leaves.get(targetIdx), proof, root));
                assertFalse(MerkleTree.verifyProof("wrong-leaf", proof, root));
            }
        }
    }

    @Test
    void tamperedProofOrWrongRootFailsVerification() {
        List<String> leaves = List.of("a", "b", "c", "d");
        String root = MerkleTree.computeRoot(leaves);
        List<MerkleStep> proof = MerkleTree.generateProof(leaves, "b");

        assertTrue(MerkleTree.verifyProof("b", proof, root));
        assertFalse(MerkleTree.verifyProof("b", proof, "f".repeat(64)));

        List<MerkleStep> tamperedProof = List.of(
                new MerkleStep("0".repeat(64), proof.get(0).siblingDirection()),
                proof.get(1));
        assertFalse(MerkleTree.verifyProof("b", tamperedProof, root));
    }

    @Test
    void blockchainGeneratesAndVerifiesInclusionProof() {
        Blockchain chain = new Blockchain(1);
        chain.addCommitment("human-1");
        chain.addCommitment("human-2");
        chain.addCommitment("human-3");
        chain.mineBlock();

        Optional<MerkleInclusionProof> proof = chain.generateInclusionProof("human-2");
        assertTrue(proof.isPresent());
        assertEquals(1, proof.get().blockIndex());
        assertTrue(chain.verifyInclusionProof("human-2", proof.get()));
        assertFalse(chain.verifyInclusionProof("human-999", proof.get()));
        assertTrue(chain.generateInclusionProof("missing").isEmpty());
    }
}

