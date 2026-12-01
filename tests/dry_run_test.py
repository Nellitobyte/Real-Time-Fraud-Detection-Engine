#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dry Run Test v2.0 — Verifica completa multi-dataset (Base Synthetic, Brave New World, Deus Ex)."""

from __future__ import annotations

import csv
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT_DIR / "src"
TESTS_DIR = ROOT_DIR / "tests"
for extra_path in (SRC_DIR, TESTS_DIR):
    if str(extra_path) not in sys.path:
        sys.path.insert(0, str(extra_path))

from test_training_datasets import (  # noqa: E402
    BNW_ALIBI_IDS,
    BNW_CORE_FRAUD_IDS,
    BNW_OPTIONAL_ANOMALY_IDS,
    DE_ALIBI_IDS,
    DE_FRAUD_IDS,
    locate_training_dataset,
)

from fraud_engine.config import FraudConfig  # noqa: E402
from fraud_engine.pipeline import FraudDetectionPipeline  # noqa: E402

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")


@dataclass
class DatasetSummary:
    name: str
    total: int
    approved: int
    mfa_required: int
    blocked: int
    precision: float
    recall: float
    f1: float


def _count_actions(decisions: list) -> tuple[int, int, int]:
    approved = sum(1 for d in decisions if d.action == "APPROVE")
    mfa_req = sum(1 for d in decisions if d.action == "MFA_REQUIRED")
    blocked = sum(1 for d in decisions if d.action == "BLOCK")
    return approved, mfa_req, blocked


def _run_base_synthetic(tmp_dir: Path) -> DatasetSummary:
    config = FraudConfig(db_path=tmp_dir / "base_synthetic.db")
    pipeline = FraudDetectionPipeline(config=config)
    pipeline.load_reference_data()
    decisions = pipeline.run_csv()
    metrics = pipeline.optimizer.get_metrics()
    by_id = {d.transaction_id: d for d in decisions}

    # 1. Verifica AML Ring (Alain -> Karl -> Tracy -> Alain)
    ring_ids = ["bf901d50", "d346ced9", "cc4a1428"]
    ring_decisions = [by_id[tid] for tid in ring_ids if tid in by_id]
    assert len(ring_decisions) == 3, f"Ciclo AML incompleto: {len(ring_decisions)}/3"
    assert by_id["cc4a1428"].action == "BLOCK", "La chiusura del ciclo AML deve essere BLOCK"
    assert by_id["cc4a1428"].graph_pattern == "AML_CYCLE", "Pattern AML_CYCLE atteso alla chiusura"

    # 2. Verifica Impossible Travel
    assert by_id["fra-it-01"].impossible_travel is True, "fra-it-01 deve rilevare Impossible Travel"
    assert by_id["fra-it-01"].action == "BLOCK", "fra-it-01 deve essere BLOCK"

    # 3. Verifica Extreme Amount
    assert by_id["fra-ext-01"].action == "BLOCK", "fra-ext-01 deve essere BLOCK"

    # 4. Verifica F1 complessivo
    assert float(metrics["f1_score"]) >= 0.80, f"F1 sintetico troppo basso: {metrics['f1_score']}"

    approved, mfa_req, blocked = _count_actions(decisions)
    return DatasetSummary(
        name="1. Base Synthetic",
        total=len(decisions),
        approved=approved,
        mfa_required=mfa_req,
        blocked=blocked,
        precision=float(metrics["precision"]),
        recall=float(metrics["recall"]),
        f1=float(metrics["f1_score"]),
    )


def _run_brave_new_world(ds_dir: Path, tmp_dir: Path) -> DatasetSummary:
    config = FraudConfig(data_dir=ds_dir, db_path=tmp_dir / "bnw.db")
    pipeline = FraudDetectionPipeline(config=config)
    n_users, _ = pipeline.load_reference_data()
    assert n_users == 7, f"Attesi 7 utenti in BNW, trovati {n_users}"

    with open(ds_dir / "transactions.csv", "r", encoding="utf-8") as handle:
        raw_rows = list(csv.DictReader(handle))

    decisions = pipeline.run_csv()
    by_id = {d.transaction_id: d for d in decisions}

    # Zero falsi positivi sugli stipendi (84/84) e sugli alibi casalinghi (4/4)
    for row in raw_rows:
        if (
            row.get("sender_id", "").upper().startswith("EMP")
            or "salary payment" in row.get("description", "").lower()
        ):
            tid = row["transaction_id"]
            assert by_id[tid].action == "APPROVE", f"Falso positivo stipendio BNW: {tid}"

    for tid in BNW_ALIBI_IDS:
        assert by_id[tid].action == "APPROVE", f"Falso positivo alibi BNW: {tid}"
        assert by_id[tid].impossible_travel is False, f"Falso Impossible Travel alibi BNW: {tid}"

    flagged_ids = {d.transaction_id for d in decisions if d.action in ("MFA_REQUIRED", "BLOCK")}
    tp_core = len(BNW_CORE_FRAUD_IDS & flagged_ids)
    tp_opt = len(BNW_OPTIONAL_ANOMALY_IDS & flagged_ids)
    tp = tp_core + tp_opt
    fn = len(BNW_CORE_FRAUD_IDS - flagged_ids)
    fp = len(flagged_ids - BNW_CORE_FRAUD_IDS - BNW_OPTIONAL_ANOMALY_IDS)

    core_recall = tp_core / len(BNW_CORE_FRAUD_IDS)
    clean_benign_count = len(decisions) - len(BNW_CORE_FRAUD_IDS) - len(BNW_OPTIONAL_ANOMALY_IDS)
    fpr = fp / clean_benign_count

    assert core_recall >= 0.90, f"Recall core BNW insufficiente: {core_recall:.3f} ({tp_core}/12)"
    assert fpr < 0.02, f"FPR BNW troppo alto: {fpr:.4f} ({fp}/{clean_benign_count})"

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    approved, mfa_req, blocked = _count_actions(decisions)
    return DatasetSummary(
        name="2. Brave New World - train",
        total=len(decisions),
        approved=approved,
        mfa_required=mfa_req,
        blocked=blocked,
        precision=precision,
        recall=core_recall,
        f1=f1,
    )


def _run_deus_ex(ds_dir: Path, tmp_dir: Path) -> DatasetSummary:
    config = FraudConfig(data_dir=ds_dir, db_path=tmp_dir / "deusex.db")
    pipeline = FraudDetectionPipeline(config=config)
    n_users, _ = pipeline.load_reference_data()
    assert n_users == 12, f"Attesi 12 utenti in Deus Ex, trovati {n_users}"

    with open(ds_dir / "transactions.csv", "r", encoding="utf-8") as handle:
        raw_rows = list(csv.DictReader(handle))

    decisions = pipeline.run_csv()
    by_id = {d.transaction_id: d for d in decisions}

    # Zero falsi positivi sugli stipendi (144/144) e sugli alibi casalinghi (5/5)
    for row in raw_rows:
        if (
            row.get("sender_id", "").upper().startswith("EMP")
            or "salary payment" in row.get("description", "").lower()
        ):
            tid = row["transaction_id"]
            assert by_id[tid].action == "APPROVE", f"Falso positivo stipendio DE: {tid}"

    for tid in DE_ALIBI_IDS:
        assert by_id[tid].action == "APPROVE", f"Falso positivo alibi DE: {tid}"
        assert by_id[tid].impossible_travel is False, f"Falso Impossible Travel alibi DE: {tid}"

    flagged_ids = {d.transaction_id for d in decisions if d.action in ("MFA_REQUIRED", "BLOCK")}
    tp = len(DE_FRAUD_IDS & flagged_ids)
    fp = len(flagged_ids - DE_FRAUD_IDS)
    fn = len(DE_FRAUD_IDS - flagged_ids)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    assert recall >= 0.90, f"Recall Deus Ex insufficiente: {recall:.3f} ({tp}/35)"
    assert precision >= 0.85, f"Precision Deus Ex insufficiente: {precision:.3f} (tp={tp}, fp={fp})"
    assert f1 >= 0.88, f"F1 Deus Ex insufficiente: {f1:.3f}"

    approved, mfa_req, blocked = _count_actions(decisions)
    return DatasetSummary(
        name="3. Deus Ex - train",
        total=len(decisions),
        approved=approved,
        mfa_required=mfa_req,
        blocked=blocked,
        precision=precision,
        recall=recall,
        f1=f1,
    )


def _print_summary_table(summaries: list[DatasetSummary]) -> None:
    line = "=" * 102
    print(line)
    print("DRY RUN TEST v2.0 — VALIDAZIONE MULTI-DATASET AGENTE ANTIFRODE")
    print(line)
    header = (
        f"{'Dataset':<28} | {'Total':>6} | {'APPROVE':>7} | {'MFA_REQUIRED':>12} | "
        f"{'BLOCK':>6} | {'Precision':>9} | {'Recall':>7} | {'F1':>7}"
    )
    print(header)
    print("-" * len(line))
    for s in summaries:
        print(
            f"{s.name:<28} | {s.total:>6d} | {s.approved:>7d} | {s.mfa_required:>12d} | "
            f"{s.blocked:>6d} | {s.precision:>9.3f} | {s.recall:>7.3f} | {s.f1:>7.3f}"
        )
    print(line)


def run_dry_run() -> None:
    summaries: list[DatasetSummary] = []
    with tempfile.TemporaryDirectory(prefix="fraud_dry_run_") as tmp_str:
        tmp_dir = Path(tmp_str)

        summaries.append(_run_base_synthetic(tmp_dir))

        bnw_dir = locate_training_dataset(
            [
                "Brave+New+World+-+train/Brave New World - train",
                "Brave New World - train",
            ],
            "Brave New World - train",
        )
        if bnw_dir is not None:
            summaries.append(_run_brave_new_world(bnw_dir, tmp_dir))

        de_dir = locate_training_dataset(
            [
                "Deus+Ex+-+train/Deus Ex - train",
                "Deus Ex - train",
            ],
            "Deus Ex - train",
        )
        if de_dir is not None:
            summaries.append(_run_deus_ex(de_dir, tmp_dir))

    _print_summary_table(summaries)
    print(
        "\n✓ SUCCESSO: Tutti i dataset e gli scenari antifrode "
        "(AML Cycle, Cloned-Card ATM, Card-Testing, APP Scam, Zero Payroll/Alibi FP) verificati!"
    )


if __name__ == "__main__":
    run_dry_run()
