package com.humanchain.chain;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProofOfWorkTest {

    @Test
    void benchmarkMeasuresAverageTimeAcrossDifficulties() {
        List<ProofOfWork.MiningBenchmarkResult> results = ProofOfWork.benchmark(1, 2, 2);
        assertEquals(2, results.size());
        assertEquals(1, results.get(0).difficulty());
        assertEquals(2, results.get(1).difficulty());
        assertTrue(results.get(0).averageMillis() >= 0.0);
        assertTrue(results.get(1).averageNonces() >= 0.0);
    }

    @Test
    void negativeDifficultyIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> ProofOfWork.meetsDifficulty("00abc", -1));
    }
}

