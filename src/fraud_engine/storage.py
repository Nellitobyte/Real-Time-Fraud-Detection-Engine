"""Persistenza concorrente su SQLite in modalità WAL (Write-Ahead Logging)."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .schemas import FraudDecision


class FraudStateStore:
    """Archivio SQLite WAL per condivisione lock-free tra motore streaming e dashboard."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=15000;")
        return conn

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connection() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS decisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    transaction_id TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    sender_iban TEXT NOT NULL,
                    recipient_iban TEXT NOT NULL,
                    amount REAL NOT NULL,
                    city TEXT NOT NULL,
                    latitude REAL NOT NULL,
                    longitude REAL NOT NULL,
                    prev_latitude REAL,
                    prev_longitude REAL,
                    h3_cell TEXT NOT NULL,
                    action TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    risk_score_100 REAL NOT NULL,
                    graph_score REAL NOT NULL,
                    spatial_score REAL NOT NULL,
                    ml_score REAL NOT NULL,
                    rule_score REAL NOT NULL,
                    iforest_score REAL NOT NULL,
                    autoencoder_score REAL NOT NULL,
                    hst_score REAL NOT NULL,
                    impossible_travel INTEGER NOT NULL,
                    speed_kmh REAL NOT NULL,
                    is_new_h3_zone INTEGER NOT NULL,
                    aml_cycle_nodes TEXT NOT NULL,
                    graph_pattern TEXT NOT NULL,
                    reasons TEXT NOT NULL,
                    xai_summary TEXT NOT NULL,
                    shap_contributions TEXT NOT NULL,
                    is_fraud_ground_truth INTEGER,
                    fraud_scenario TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_decisions_ts ON decisions(timestamp DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_decisions_action ON decisions(action)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS optimizer_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    metrics_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def reset(self) -> None:
        with self._connection() as conn:
            conn.execute("DELETE FROM decisions")
            conn.execute("DELETE FROM optimizer_state")
            conn.commit()

    @staticmethod
    def _decision_params(d: FraudDecision) -> tuple[Any, ...]:
        gt = None if d.is_fraud_ground_truth is None else (1 if d.is_fraud_ground_truth else 0)
        return (
            d.transaction_id,
            d.timestamp.isoformat(),
            d.user_id,
            d.sender_iban,
            d.recipient_iban,
            float(d.amount),
            d.city,
            float(d.latitude),
            float(d.longitude),
            d.prev_latitude,
            d.prev_longitude,
            d.h3_cell,
            d.action,
            float(d.risk_score),
            float(d.risk_score_100),
            float(d.graph_score),
            float(d.spatial_score),
            float(d.ml_score),
            float(d.rule_score),
            float(d.iforest_score),
            float(d.autoencoder_score),
            float(d.hst_score),
            1 if d.impossible_travel else 0,
            float(d.speed_kmh),
            1 if d.is_new_h3_zone else 0,
            json.dumps(d.aml_cycle_nodes, ensure_ascii=False),
            d.graph_pattern,
            json.dumps(d.reasons, ensure_ascii=False),
            d.xai_summary,
            json.dumps([c.model_dump() for c in d.shap_contributions], ensure_ascii=False),
            gt,
            d.fraud_scenario,
        )

    def save_decision(self, decision: FraudDecision) -> None:
        self.save_decisions_batch([decision])

    def save_decisions_batch(self, decisions: list[FraudDecision]) -> None:
        if not decisions:
            return
        sql = """
            INSERT OR REPLACE INTO decisions (
                transaction_id, timestamp, user_id, sender_iban, recipient_iban,
                amount, city, latitude, longitude, prev_latitude, prev_longitude,
                h3_cell, action, risk_score, risk_score_100, graph_score,
                spatial_score, ml_score, rule_score, iforest_score, autoencoder_score,
                hst_score, impossible_travel, speed_kmh, is_new_h3_zone,
                aml_cycle_nodes, graph_pattern, reasons, xai_summary,
                shap_contributions, is_fraud_ground_truth, fraud_scenario
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """
        rows = [self._decision_params(d) for d in decisions]
        with self._connection() as conn:
            conn.executemany(sql, rows)
            conn.commit()

    def save_metrics(self, metrics: dict[str, Any]) -> None:
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc).isoformat()
        with self._connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO optimizer_state (id, metrics_json, updated_at)
                VALUES (1, ?, ?)
                """,
                (json.dumps(metrics, ensure_ascii=False), now),
            )
            conn.commit()

    def get_recent_decisions(self, limit: int = 1000) -> list[dict[str, Any]]:
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT * FROM decisions ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()

        result: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["impossible_travel"] = bool(item["impossible_travel"])
            item["is_new_h3_zone"] = bool(item["is_new_h3_zone"])
            item["aml_cycle_nodes"] = json.loads(item["aml_cycle_nodes"] or "[]")
            item["reasons"] = json.loads(item["reasons"] or "[]")
            item["shap_contributions"] = json.loads(item["shap_contributions"] or "[]")
            if item["is_fraud_ground_truth"] is not None:
                item["is_fraud_ground_truth"] = bool(item["is_fraud_ground_truth"])
            result.append(item)
        return result

    def get_summary_metrics(self) -> dict[str, Any]:
        with self._connection() as conn:
            counts = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN action = 'APPROVE' THEN 1 ELSE 0 END) AS approved,
                    SUM(CASE WHEN action = 'MFA_REQUIRED' THEN 1 ELSE 0 END) AS mfa_required,
                    SUM(CASE WHEN action = 'BLOCK' THEN 1 ELSE 0 END) AS blocked,
                    SUM(CASE WHEN is_fraud_ground_truth = 1 AND action IN ('BLOCK', 'MFA_REQUIRED') THEN 1 ELSE 0 END) AS tp,
                    SUM(CASE WHEN is_fraud_ground_truth = 0 AND action IN ('BLOCK', 'MFA_REQUIRED') THEN 1 ELSE 0 END) AS fp,
                    SUM(CASE WHEN is_fraud_ground_truth = 0 AND action = 'APPROVE' THEN 1 ELSE 0 END) AS tn,
                    SUM(CASE WHEN is_fraud_ground_truth = 1 AND action = 'APPROVE' THEN 1 ELSE 0 END) AS fn
                FROM decisions
                """
            ).fetchone()

            mfa_thr = 0.45
            blk_thr = 0.72
            row = conn.execute(
                "SELECT metrics_json FROM optimizer_state WHERE id = 1"
            ).fetchone()
            if row:
                opt = json.loads(row["metrics_json"])
                mfa_thr = float(opt.get("mfa_threshold", 0.45))
                blk_thr = float(opt.get("block_threshold", 0.72))

            tp = int(counts["tp"] or 0)
            fp = int(counts["fp"] or 0)
            tn = int(counts["tn"] or 0)
            fn = int(counts["fn"] or 0)
            precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
            recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
            f1 = (
                (2.0 * precision * recall) / (precision + recall)
                if (precision + recall) > 0
                else 0.0
            )
            return {
                "total": int(counts["total"] or 0),
                "approved": int(counts["approved"] or 0),
                "mfa_required": int(counts["mfa_required"] or 0),
                "blocked": int(counts["blocked"] or 0),
                "tp": tp,
                "fp": fp,
                "tn": tn,
                "fn": fn,
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "f1_score": round(f1, 4),
                "mfa_threshold": mfa_thr,
                "block_threshold": blk_thr,
            }

    def count_decisions(self) -> int:
        with self._connection() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM decisions").fetchone()
            return int(row["cnt"] or 0)
