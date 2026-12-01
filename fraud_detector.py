#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Entrypoint Batch CLI per il Real-Time Fraud Detection Engine v2.0."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from fraud_engine.config import FraudConfig, discover_datasets  # noqa: E402
from fraud_engine.pipeline import FraudDetectionPipeline  # noqa: E402
from fraud_engine.schemas import FraudDecision  # noqa: E402
from fraud_engine.storage import FraudStateStore  # noqa: E402

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")


def process_transaction(pipeline: FraudDetectionPipeline, trans: dict) -> FraudDecision:
    """Helper retrocompatibile per processare una singola transazione."""
    return pipeline.process_event(trans)


def run_batch(
    csv_path: Path | None = None,
    output_json: Path | None = Path("fraud_results.json"),
    update_db: bool = True,
    data_dir: Path | None = None,
    dataset_label: str | None = None,
) -> tuple[list[FraudDecision], dict]:
    config = FraudConfig(data_dir=data_dir) if data_dir is not None else FraudConfig()
    pipeline = FraudDetectionPipeline(config=config)
    n_users, n_pings = pipeline.load_reference_data()
    decisions = pipeline.run_csv(csv_path)
    metrics = pipeline.optimizer.get_metrics()

    if update_db and config.db_path is not None:
        store = FraudStateStore(config.db_path)
        store.reset()
        store.save_decisions_batch(decisions)
        store.save_metrics(metrics)

    if output_json is not None:
        payload = [d.model_dump(mode="json") for d in decisions]
        output_json.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
        )

    header_label = f" [{dataset_label}]" if dataset_label else ""
    print("=" * 88)
    print(f"REAL-TIME FRAUD DETECTION ENGINE v2.0 — ANALISI BATCH{header_label}")
    print("=" * 88)
    print(
        f"Utenti censiti: {n_users} (Biotag collegati: {len(pipeline.biotag_to_user_key)}) | "
        f"Ping H3 storici: {n_pings} | Transazioni: {len(decisions)}"
    )
    print("-" * 88)
    for d in decisions:
        if d.action != "APPROVE":
            print(
                f"[{d.action:12}] {d.transaction_id[:12]:12} | {d.user_id[:22]:22} | "
                f"Score: {d.risk_score:.3f} | {d.xai_summary[:68]}"
            )
    print("-" * 88)
    print(
        f"APPROVE: {metrics['approved']} | MFA_REQUIRED: {metrics['mfa_required']} | "
        f"BLOCK: {metrics['blocked']}"
    )
    if metrics["tp"] + metrics["fp"] + metrics["fn"] > 0:
        print(
            f"Metriche (Ground Truth) -> Precision: {metrics['precision']:.3f} | "
            f"Recall: {metrics['recall']:.3f} | F1-Score: {metrics['f1_score']:.3f} "
            f"(TP={metrics['tp']}, FP={metrics['fp']}, FN={metrics['fn']}, TN={metrics['tn']})"
        )
    print("=" * 88)
    return decisions, metrics


def run_all_datasets(update_base_db: bool = True) -> list[tuple[str, dict]]:
    """Esegue l'analisi su tutti i dataset scoperti automaticamente sotto data/."""
    datasets = discover_datasets(ROOT_DIR / "data")
    summary: list[tuple[str, dict]] = []
    base_data_resolved = (ROOT_DIR / "data").resolve()

    for label, ds_dir in datasets:
        is_base = ds_dir.resolve() == base_data_resolved
        out_json = Path("fraud_results.json") if is_base else None
        _, metrics = run_batch(
            csv_path=None,
            output_json=out_json,
            update_db=(update_base_db and is_base),
            data_dir=ds_dir,
            dataset_label=label,
        )
        summary.append((label, metrics))

    print("\nRIEPILOGO MULTI-DATASET:")
    print(f"{'Dataset':28} | {'Total':>6} | {'APPROVE':>7} | {'MFA':>5} | {'BLOCK':>6}")
    print("-" * 66)
    for label, m in summary:
        print(
            f"{label[:28]:28} | {int(m['total']):6d} | {int(m['approved']):7d} | "
            f"{int(m['mfa_required']):5d} | {int(m['blocked']):6d}"
        )
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Analisi batch delle transazioni antifrode.")
    parser.add_argument("--csv", type=Path, default=None, help="Percorso opzionale al CSV")
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Cartella dataset contenente users.json, locations.json, transactions.csv",
    )
    parser.add_argument(
        "--all-datasets",
        action="store_true",
        help="Esegue automaticamente tutti i dataset presenti sotto data/",
    )
    parser.add_argument(
        "--output", type=Path, default=Path("fraud_results.json"), help="Output JSON"
    )
    parser.add_argument("--no-db", action="store_true", help="Non aggiornare fraud_state.db")
    args = parser.parse_args()

    if args.all_datasets:
        run_all_datasets(update_base_db=not args.no_db)
    else:
        label = args.data_dir.name if args.data_dir is not None else None
        run_batch(
            csv_path=args.csv,
            output_json=args.output,
            update_db=not args.no_db,
            data_dir=args.data_dir,
            dataset_label=label,
        )


if __name__ == "__main__":
    main()
