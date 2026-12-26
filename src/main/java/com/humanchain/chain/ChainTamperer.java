package com.humanchain.chain;

import java.util.List;
import java.util.Objects;

/**
 * Isolated simulation helper allowing tampering demonstrations to substitute
 * a block inside a <em>demonstration</em> chain without exposing mutable internals on
 * {@link Blockchain}'s public API.
 */
public final class ChainTamperer {

    private ChainTamperer() {}

    /**
     * Replaces the block at {@code index} in the given chain and returns the original block.
     * Intended exclusively for tampering demonstrations and security tests.
     */
    public static Block replaceBlockForSimulation(Blockchain chain, int index, Block replacement) {
        Objects.requireNonNull(chain, "chain");
        Objects.requireNonNull(replacement, "replacement");
        List<Block> blocks = chain.blocksForTesting();
        if (index < 0 || index >= blocks.size()) {
            throw new IndexOutOfBoundsException(
                    "Block index out of range (0.." + (blocks.size() - 1) + "): " + index);
        }
        return blocks.set(index, replacement);
    }
}
