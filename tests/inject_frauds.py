#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Simulatore di attacchi live: inietta frodi nel CSV (per streaming) o direttamente in SQLite WAL."""

from __future__ import annotations

import argparse
import csv
import sys
import uuid
from datetime import datetime, timedelta
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from fraud_engine.config import FraudConfig  # noqa: E402
from fraud_engine.pipeline import FraudDetectionPipeline  # noqa: E402
from fraud_engine.storage import FraudStateStore  # noqa: E402

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


def build_attack_transactions(scenario: str = "aml_ring", base_time: datetime | None = None) -> list[dict]:
    ts = base_time or datetime(2026, 5, 15, 22, 30, 0)
    tag = uuid.uuid4().hex[:6]

    if scenario == "impossible_travel":
        return [
            {
                "transaction_id": f"inj-it-a-{tag}",
                "sender": "Marco Rossi",
                "recipient": "Esselunga Milano",
                "sender_iban": "IT87X9744454583635094041887",
                "recipient_iban": "IT00MERCH0000000000000001",
                "amount": 55.00,
                "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "lat": 45.4642,
                "lng": 9.1900,
                "city": "Milano",
                "transaction_type": "in-person",
                "is_fraud": "False",
                "fraud_scenario": "LEGITIMATE",
            },
            {
                "transaction_id": f"inj-it-b-{tag}",
                "sender": "Marco Rossi",
                "recipient": "Fifth Ave Luxury",
                "sender_iban": "IT87X9744454583635094041887",
                "recipient_iban": "US99LUXURY0001",
                "amount": 2400.00,
                "timestamp": (ts + timedelta(minutes=12)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "lat": 40.7128,
                "lng": -74.0060,
                "city": "New York",
                "transaction_type": "in-person",
                "is_fraud": "True",
                "fraud_scenario": "IMPOSSIBLE_TRAVEL",
            },
        ]

    if scenario == "fan_out":
        return [
            {
                "transaction_id": f"inj-fo-{i}-{tag}",
                "sender": "Andrea Bruno",
                "recipient": f"Mule Dest {i}",
                "sender_iban": "IT77B0503401600000000234567",
                "recipient_iban": f"IT00MULE{tag}{i:04d}",
                "amount": 480.00,
                "timestamp": (ts + timedelta(minutes=i * 2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "lat": 41.9028,
                "lng": 12.4964,
                "city": "Roma",
                "transaction_type": "transfer",
                "is_fraud": "True" if i >= 7 else "False",
                "fraud_scenario": "FAN_OUT" if i >= 7 else "FAN_OUT_PREP",
            }
            for i in range(9)
        ]

    # Default: aml_ring
    return [
        {
            "transaction_id": f"inj-aml1-{tag}",
            "sender": "Alain Regnier",
            "recipient": "Karl-Hermann Girschner",
            "sender_iban": "FR76300060050000008066026",
            "recipient_iban": "DE89370400440532013456",
            "amount": 4100.00,
            "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "lat": 47.3769,
            "lng": 8.5417,
            "city": "Zurich",
            "transaction_type": "transfer",
            "is_fraud": "True",
            "fraud_scenario": "AML_RING",
        },
        {
            "transaction_id": f"inj-aml2-{tag}",
            "sender": "Karl-Hermann Girschner",
            "recipient": "Tracy Birch",
            "sender_iban": "DE89370400440532013456",
            "recipient_iban": "GB82WEST12345698765432",
            "amount": 4050.00,
            "timestamp": (ts + timedelta(minutes=4)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "lat": 47.3769,
            "lng": 8.5417,
            "city": "Zurich",
            "transaction_type": "transfer",
            "is_fraud": "True",
            "fraud_scenario": "AML_RING",
        },
        {
            "transaction_id": f"inj-aml3-{tag}",
            "sender": "Tracy Birch",
            "recipient": "Alain Regnier",
            "sender_iban": "GB82WEST12345698765432",
            "recipient_iban": "FR76300060050000008066026",
            "amount": 4000.00,
            "timestamp": (ts + timedelta(minutes=8)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "lat": 47.3769,
            "lng": 8.5417,
            "city": "Zurich",
            "transaction_type": "transfer",
            "is_fraud": "True",
            "fraud_scenario": "AML_RING",
        },
    ]


def append_to_csv(csv_path: Path, txs: list[dict]) -> int:
    with open(csv_path, "r", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fieldnames = list(reader.fieldnames or [])
    with open(csv_path, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        for tx in txs:
            writer.writerow({col: tx.get(col, "") for col in fieldnames})
    return len(txs)


def main() -> None:
    parser = argparse.ArgumentParser(description="Inietta frodi simulate nel sistema.")
    parser.add_argument(
        "--scenario",
        choices=["aml_ring", "impossible_travel", "fan_out"],
        default="aml_ring",
        help="Archetipo di frode da simulare",
    )
    parser.add_argument(
        "--direct",
        action="store_true",
        help="Valuta subito tramite pipeline e salva in SQLite WAL",
    )
    args = parser.parse_args()

    config = FraudConfig()
    txs = build_attack_transactions(args.scenario)

    if args.direct:
        pipeline = FraudDetectionPipeline(config=config)
        pipeline.load_reference_data()
        decisions = [pipeline.process_event(t) for t in txs]
        store = FraudStateStore(config.db_path)
        store.save_decisions_batch(decisions)
        for d in decisions:
            print(f"[{d.action}] {d.transaction_id} | Score={d.risk_score:.3f} | {d.xai_summary}")
    else:
        count = append_to_csv(config.transactions_file, txs)
        print(f"[OK] Iniettate {count} transazioni ({args.scenario}) in {config.transactions_file}")


if __name__ == "__main__":
    main()
