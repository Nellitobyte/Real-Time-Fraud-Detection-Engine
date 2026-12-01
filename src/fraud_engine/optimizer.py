"""Ottimizzatore adattivo cost-sensitive delle soglie e metriche di valutazione."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal


@dataclass(slots=True)
class AdaptiveDecisionOptimizer:
    """Gestisce soglie MFA/BLOCK, matrice di confusione live e calibrazione adattiva."""

    mfa_threshold: float = 0.45
    block_threshold: float = 0.72
    fp_cost: float = 5.0
    fn_cost: float = 10.0

    total_scored: int = 0
    approved_count: int = 0
    mfa_count: int = 0
    blocked_count: int = 0

    # Metriche calcolate solo su eventi con ground truth disponibile
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    _labeled_history: list[tuple[float, bool]] = field(default_factory=list)

    def decide_action(self, risk_score: float) -> Literal["APPROVE", "MFA_REQUIRED", "BLOCK"]:
        if risk_score >= self.block_threshold:
            return "BLOCK"
        if risk_score >= self.mfa_threshold:
            return "MFA_REQUIRED"
        return "APPROVE"

    def record_outcome(
        self,
        risk_score: float,
        action: Literal["APPROVE", "MFA_REQUIRED", "BLOCK"],
        actual_fraud: bool | None = None,
    ) -> None:
        self.total_scored += 1
        if action == "BLOCK":
            self.blocked_count += 1
        elif action == "MFA_REQUIRED":
            self.mfa_count += 1
        else:
            self.approved_count += 1

        if actual_fraud is None:
            return

        flagged = action in ("BLOCK", "MFA_REQUIRED")
        if actual_fraud and flagged:
            self.tp += 1
        elif actual_fraud and not flagged:
            self.fn += 1
        elif not actual_fraud and flagged:
            self.fp += 1
        else:
            self.tn += 1

        self._labeled_history.append((risk_score, actual_fraud))
        if len(self._labeled_history) >= 50 and len(self._labeled_history) % 25 == 0:
            self._adapt_thresholds()

    def _adapt_thresholds(self) -> None:
        labeled_total = self.tp + self.fp + self.tn + self.fn
        if labeled_total < 50:
            return
        fp_rate = self.fp / labeled_total
        fn_rate = self.fn / labeled_total

        if fp_rate > 0.08:
            self.mfa_threshold = min(0.58, round(self.mfa_threshold + 0.02, 3))
            self.block_threshold = min(0.86, round(self.block_threshold + 0.02, 3))
        elif fn_rate > 0.05:
            self.mfa_threshold = max(0.35, round(self.mfa_threshold - 0.02, 3))
            self.block_threshold = max(0.65, round(self.block_threshold - 0.02, 3))

    def get_metrics(self) -> dict[str, float | int]:
        precision = self.tp / (self.tp + self.fp) if (self.tp + self.fp) > 0 else 0.0
        recall = self.tp / (self.tp + self.fn) if (self.tp + self.fn) > 0 else 0.0
        f1 = (
            (2.0 * precision * recall) / (precision + recall)
            if (precision + recall) > 0
            else 0.0
        )
        return {
            "total": self.total_scored,
            "approved": self.approved_count,
            "mfa_required": self.mfa_count,
            "blocked": self.blocked_count,
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "mfa_threshold": self.mfa_threshold,
            "block_threshold": self.block_threshold,
        }
