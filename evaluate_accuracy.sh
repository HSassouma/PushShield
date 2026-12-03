#!/bin/bash
# Reproducible accuracy evaluation for PushShield detection
# Run: bash evaluate_accuracy.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENGINE="$SCRIPT_DIR/pushshield.exe"

echo "=== PushShield Detection Accuracy Evaluation ==="
echo ""

# Load corpus cases and run each through the scanner
# This uses the internal corpus test framework

echo "Running corpus-based accuracy evaluation..."
go test ./internal/corpus/ -v -count=1 2>&1

echo ""
echo "=== Evaluation Complete ==="
echo "Review the output above for:"
echo "- TP (True Positives): detected secrets that should be found"
echo "- FP (False Positives): benign text flagged as secrets"
echo "- TN (True Negatives): benign text correctly ignored"
echo "- FN (False Negatives): secrets missed by the scanner"
echo "- Precision = TP / (TP + FP)"
echo "- Recall = TP / (TP + FN)"
echo "- FPR = FP / (FP + TN)"
echo "- FNR = FN / (FN + TP)"
echo ""
echo "Targets (from Q2 decision):"
echo "  - Recall >= 95%"
echo "  - FPR <= 5%"
