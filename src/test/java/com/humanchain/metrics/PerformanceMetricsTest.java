package com.humanchain.metrics;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PerformanceMetricsTest {

    @Test
    void metricsScaleLogarithmicallyForMerkleProofsAndLinearlyForBlocks() {
        List<PerformanceMetrics.ScaleMetric> metrics = PerformanceMetrics.measure(List.of(10, 100), 1);
        assertEquals(2, metrics.size());

        PerformanceMetrics.ScaleMetric m10 = metrics.get(0);
        PerformanceMetrics.ScaleMetric m100 = metrics.get(1);

        assertEquals(10, m10.humanCount());
        assertEquals(100, m100.humanCount());
        assertEquals(4, m10.merkleProofSteps());  // ceil(log2(10)) = 4
        assertEquals(7, m100.merkleProofSteps()); // ceil(log2(100)) = 7

        assertTrue(m100.blockSizeBytes() > m10.blockSizeBytes());
        assertTrue(m100.merkleProofBytes() > m10.merkleProofBytes());
        assertTrue(m10.registrationTotalMs() >= 0.0);
        assertTrue(m10.merkleVerifyAvgUs() >= 0.0);

        String table = PerformanceMetrics.formatMarkdownTable(metrics);
        assertTrue(table.contains("| Humans |"));
        assertTrue(table.contains("100"));
    }

    @Test
    void invalidCountsAndNegativeDifficultyAreRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> PerformanceMetrics.measure(List.of(0), 1));
        assertThrows(IllegalArgumentException.class,
                () -> PerformanceMetrics.measure(List.of(10), -1));
    }
}
