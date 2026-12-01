#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Entrypoint Streaming Pub/Sub con PartitionedEventBroker e SQLite WAL."""

from __future__ import annotations

import argparse
import csv
import logging
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from fraud_engine.broker import PartitionedEventBroker  # noqa: E402
from fraud_engine.config import FraudConfig  # noqa: E402
from fraud_engine.pipeline import FraudDetectionPipeline  # noqa: E402
from fraud_engine.schemas import FraudDecision, TransactionEvent  # noqa: E402
from fraud_engine.storage import FraudStateStore  # noqa: E402

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("fraud_streaming")


def run_streaming(
    csv_path: Path | None = None,
    delay: float = 0.02,
    once: bool = False,
    loop_wait: bool = False,
    data_dir: Path | None = None,
) -> dict:
    resolved_dir: Path | None = Path(data_dir) if data_dir is not None else None
    if resolved_dir is None and csv_path is not None:
        csv_parent = Path(csv_path).parent
        if (csv_parent / "users.json").exists():
            resolved_dir = csv_parent

    if resolved_dir is not None:
        config = FraudConfig(
            data_dir=resolved_dir,
            db_path=resolved_dir / "fraud_state.db",
        )
    else:
        config = FraudConfig()

    target_csv = Path(csv_path) if csv_path is not None else config.transactions_file

    pipeline = FraudDetectionPipeline(config=config)
    n_users, n_pings = pipeline.load_reference_data()

    store = FraudStateStore(config.db_path)
    store.reset()

    broker = PartitionedEventBroker(num_partitions=4)
    seen_tx_ids: set[str] = set()

    def on_transaction(raw_row: dict) -> None:
        decision: FraudDecision = pipeline.process_event(raw_row)
        store.save_decision(decision)
        store.save_metrics(pipeline.optimizer.get_metrics())
        if decision.action in ("BLOCK", "MFA_REQUIRED"):
            broker.publish("alerts_topic", decision, key=decision.sender_iban)

    def on_alert(decision: FraudDecision) -> None:
        logger.warning(
            "[%s] TX=%s | User=%s | Score=%.3f | %s",
            decision.action,
            decision.transaction_id,
            decision.user_id,
            decision.risk_score,
            decision.xai_summary,
        )

    broker.subscribe("transactions_topic", on_transaction)
    broker.subscribe("alerts_topic", on_alert, partitions=1)

    logger.info(
        "Streaming avviato (utenti=%d, ping_H3=%d, db=%s)",
        n_users,
        n_pings,
        config.db_path,
    )

    def publish_new_rows() -> int:
        if not target_csv.exists():
            return 0
        rows_to_send: list[dict] = []
        with open(target_csv, "r", encoding="utf-8-sig", errors="replace") as handle:
            reader = csv.DictReader(line.replace("\0", "") for line in handle)
            for row in reader:
                ev = TransactionEvent.model_validate(row)
                if ev.transaction_id not in seen_tx_ids:
                    seen_tx_ids.add(ev.transaction_id)
                    rows_to_send.append(row)

        rows_to_send.sort(key=lambda r: TransactionEvent.model_validate(r).timestamp)
        for row in rows_to_send:
            ev = TransactionEvent.model_validate(row)
            key = ev.sender_iban or ev.sender or ev.transaction_id
            broker.publish("transactions_topic", row, key=key)
            if delay > 0:
                time.sleep(delay)
        return len(rows_to_send)

    sent = publish_new_rows()
    broker.wait_until_drained(timeout=30.0)
    logger.info("Batch iniziale completato: %d transazioni elaborate.", sent)

    if not once:
        logger.info("Modalità watch attiva su '%s' (Ctrl+C per terminare)...", target_csv)
        try:
            while True:
                added = publish_new_rows()
                if added > 0:
                    broker.wait_until_drained(timeout=15.0)
                    logger.info("Elaborate %d nuove transazioni iniettate.", added)
                time.sleep(1.0 if loop_wait else 0.5)
        except KeyboardInterrupt:
            logger.info("Arresto streaming richiesto dall'utente.")

    metrics = pipeline.optimizer.get_metrics()
    store.save_metrics(metrics)
    broker.close()
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Motore streaming antifrode Pub/Sub.")
    parser.add_argument("--csv", type=Path, default=None, help="Percorso al file CSV")
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Cartella dataset contenente users.json, locations.json e transactions.csv",
    )
    parser.add_argument("--delay", type=float, default=0.02, help="Ritardo tra eventi (sec)")
    parser.add_argument("--once", action="store_true", help="Elabora il CSV una volta ed esci")
    parser.add_argument("--loop-wait", action="store_true", help="Attendi nuove righe CSV in coda")
    args = parser.parse_args()

    metrics = run_streaming(
        csv_path=args.csv,
        delay=args.delay,
        once=args.once,
        loop_wait=args.loop_wait,
        data_dir=args.data_dir,
    )
    print(
        f"[STREAMING DONE] Total={metrics['total']} | Approve={metrics['approved']} | "
        f"MFA={metrics['mfa_required']} | Block={metrics['blocked']} | F1={metrics['f1_score']:.3f}"
    )


if __name__ == "__main__":
    main()
