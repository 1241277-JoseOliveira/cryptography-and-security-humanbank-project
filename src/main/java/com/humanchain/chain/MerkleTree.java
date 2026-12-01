package com.humanchain.chain;

import com.humanchain.util.Hashing;

import java.util.ArrayList;
import java.util.List;

public final class MerkleTree {

    private MerkleTree() {}

    public static String computeRoot(List<String> leaves) {
        if (leaves.isEmpty()) {
            return Hashing.sha256Hex("empty");
        }

        List<String> level = new ArrayList<>();
        for (String leaf : leaves) {
            level.add(Hashing.sha256Hex("leaf:" + leaf));
        }

        while (level.size() > 1) {
            List<String> next = new ArrayList<>();
            for (int i = 0; i < level.size(); i += 2) {
                String left = level.get(i);
                String right = (i + 1 < level.size()) ? level.get(i + 1) : left;
                next.add(Hashing.sha256Hex("node:" + left + right));
            }
            level = next;
        }
        return level.get(0);
    }
}