"""Microservizio API REST FastAPI thread-safe per il motore antifrode v2.1."""

from __future__ import annotations

import csv
import io
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, Query, Response
from pydantic import AliasChoices, BaseModel, ConfigDict, Field

from . import __version__
from .config import FraudConfig
from .pipeline import FraudDetectionPipeline
from .schemas import FraudDecision, TransactionEvent
from .storage import FraudStateStore

REPORT_CSV_COLUMNS: tuple[str, ...] = (
    "transaction_id",
    "timestamp",
    "user_id",
    "sender_iban",
    "recipient_iban",
    "amount",
    "city",
    "latitude",
    "longitude",
    "h3_cell",
    "action",
    "risk_score",
    "risk_score_100",
    "graph_score",
    "spatial_score",
    "ml_score",
    "rule_score",
    "iforest_score",
    "autoencoder_score",
    "hst_score",
    "impossible_travel",
    "speed_kmh",
    "is_new_h3_zone",
    "graph_pattern",
    "is_fraud_ground_truth",
    "fraud_scenario",
    "xai_summary",
    "reasons",
    "aml_cycle_nodes",
)


class BatchScoreRequest(BaseModel):
    """Payload batch flessibile: accetta sia 'events' che 'transactions'."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    events: list[TransactionEvent] = Field(
        validation_alias=AliasChoices("events", "transactions")
    )


class BatchScoreResponse(BaseModel):
    """Risposta strutturata per lo scoring batch cronologico."""

    count: int
    decisions: list[FraudDecision]
    metrics: dict[str, Any]


def _decision_to_csv_row(row: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for col in REPORT_CSV_COLUMNS:
        val = row.get(col)
        if col in {"reasons", "aml_cycle_nodes"}:
            out[col] = "; ".join(str(x) for x in val) if isinstance(val, list) else (val or "")
        elif val is None:
            out[col] = ""
        else:
            out[col] = val
    return out


def _resolve_metrics(
    pipeline: FraudDetectionPipeline,
    store: FraudStateStore,
) -> dict[str, Any]:
    """Restituisce metriche live coerenti con lo stato persistito in SQLite."""
    total_scored = pipeline.optimizer.total_scored
    db_count = store.count_decisions()
    if total_scored > 0 and db_count == total_scored:
        return dict(pipeline.optimizer.get_metrics())
    if db_count > 0:
        return store.get_summary_metrics()
    return dict(pipeline.optimizer.get_metrics())


def create_app(
    data_dir: str | Path | None = None,
    db_path: str | Path | None = None,
    preload_csv: bool = False,
) -> FastAPI:
    """Factory dell'applicazione FastAPI con isolamento esplicito di data_dir e db_path."""
    resolved_data_dir = Path(data_dir) if data_dir is not None else None
    resolved_db_path = (
        Path(db_path)
        if db_path is not None
        else (resolved_data_dir / "fraud_state.db" if resolved_data_dir is not None else None)
    )
    cfg = FraudConfig(data_dir=resolved_data_dir, db_path=resolved_db_path)

    pipeline = FraudDetectionPipeline(config=cfg)
    pipeline.load_reference_data()
    assert cfg.db_path is not None
    store = FraudStateStore(cfg.db_path)

    if preload_csv and cfg.transactions_file.exists():
        with pipeline._lock:
            decisions = pipeline.run_csv(cfg.transactions_file)
            store.reset()
            store.save_decisions_batch(decisions)
            store.save_metrics(pipeline.optimizer.get_metrics())

    app = FastAPI(
        title="Real-Time Fraud Detection Engine API",
        version=__version__,
        description=(
            "API REST thread-safe per scoring antifrode in tempo reale, "
            "metriche adattive e export report (JSON/CSV)."
        ),
    )
    app.state.config = cfg
    app.state.pipeline = pipeline
    app.state.store = store

    @app.get("/health")
    def health() -> dict[str, Any]:
        with pipeline._lock:
            shap_ready = bool(
                pipeline.explainer._tree_explainer is not None
                or (pipeline.ml.is_ensemble_fitted and pipeline.ml.iforest is not None)
            )
            return {
                "status": "ok",
                "version": __version__,
                "data_dir": str(cfg.data_dir),
                "db_path": str(cfg.db_path),
                "registered_users": len(pipeline._registered_users),
                "biotags_linked": len(pipeline.biotag_to_user_key),
                "ml_ensemble_fitted": bool(pipeline.ml.is_ensemble_fitted),
                "ml_model_version": int(pipeline.ml.model_version),
                "shap_ready": shap_ready,
                "comms_loaded": pipeline.comms is not None,
                "decisions_in_store": store.count_decisions(),
            }

    @app.post("/v1/score", response_model=FraudDecision)
    def score_transaction(event: TransactionEvent) -> FraudDecision:
        with pipeline._lock:
            decision = pipeline.process_event(event)
            store.save_decision(decision)
            store.save_metrics(pipeline.optimizer.get_metrics())
            return decision

    @app.post("/v1/score/batch", response_model=BatchScoreResponse)
    def score_batch(
        payload: list[TransactionEvent] | BatchScoreRequest,
    ) -> BatchScoreResponse:
        raw_events = payload.events if isinstance(payload, BatchScoreRequest) else payload
        ordered = sorted(raw_events, key=lambda e: e.timestamp)
        with pipeline._lock:
            decisions = [pipeline.process_event(ev) for ev in ordered]
            if decisions:
                store.save_decisions_batch(decisions)
                store.save_metrics(pipeline.optimizer.get_metrics())
            metrics = _resolve_metrics(pipeline, store)
        return BatchScoreResponse(
            count=len(decisions),
            decisions=decisions,
            metrics=metrics,
        )

    @app.get("/v1/metrics")
    def get_metrics() -> dict[str, Any]:
        with pipeline._lock:
            return _resolve_metrics(pipeline, store)

    @app.get("/v1/report")
    def get_report(
        format: Literal["json", "csv"] = Query(default="json"),
        limit: int = Query(default=100_000, ge=1, le=1_000_000),
    ) -> Any:
        with pipeline._lock:
            decisions = store.get_recent_decisions(limit=limit)
            summary = _resolve_metrics(pipeline, store)

        if format == "csv":
            buf = io.StringIO()
            writer = csv.DictWriter(
                buf,
                fieldnames=REPORT_CSV_COLUMNS,
                extrasaction="ignore",
                lineterminator="\n",
            )
            writer.writeheader()
            for item in decisions:
                writer.writerow(_decision_to_csv_row(item))
            return Response(
                content=buf.getvalue(),
                media_type="text/csv; charset=utf-8",
                headers={
                    "Content-Disposition": 'attachment; filename="fraud_report.csv"'
                },
            )

        action_breakdown = dict(
            Counter(str(d.get("action", "UNKNOWN")) for d in decisions)
        )
        scenario_breakdown = dict(
            Counter(str(d.get("fraud_scenario") or "none") for d in decisions)
        )
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "data_dir": str(cfg.data_dir),
            "summary": summary,
            "action_breakdown": action_breakdown,
            "scenario_breakdown": scenario_breakdown,
            "total_decisions": len(decisions),
            "decisions": decisions,
        }

    return app
