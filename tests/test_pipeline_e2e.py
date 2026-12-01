"""Integration test end-to-end: CSV standard, dataset custom terzi, broker partizionato e SQLite WAL."""

from pathlib import Path

from fraud_engine.broker import PartitionedEventBroker
from fraud_engine.config import FraudConfig
from fraud_engine.pipeline import FraudDetectionPipeline
from fraud_engine.storage import FraudStateStore


def test_full_dataset_f1_and_wal_persistence(tmp_path: Path) -> None:
    cfg = FraudConfig(db_path=tmp_path / "test_state.db")
    pipeline = FraudDetectionPipeline(config=cfg)
    n_users, n_pings = pipeline.load_reference_data()
    assert n_users >= 25
    assert n_pings >= 500

    decisions = pipeline.run_csv()
    metrics = pipeline.optimizer.get_metrics()
    assert metrics["f1_score"] >= 0.85

    store = FraudStateStore(cfg.db_path)
    store.save_decisions_batch(decisions)
    store.save_metrics(metrics)

    recent = store.get_recent_decisions(limit=500)
    assert len(recent) == len(decisions)
    summary = store.get_summary_metrics()
    assert summary["blocked"] == metrics["blocked"]


def test_custom_third_party_csv_without_known_users(tmp_path: Path) -> None:
    custom_csv = tmp_path / "custom.csv"
    custom_csv.write_text(
        "transaction_id,sender,recipient,amount,timestamp,lat,lng,city\n"
        "TX-1,MarioRossi,BarRoma,18.50,2026-05-15T09:00:00,45.4642,9.1900,Milano\n"
        "TX-2,MarioRossi,NYCStore,1200.00,2026-05-15T09:10:00,40.7128,-74.0060,New York\n",
        encoding="utf-8",
    )
    pipeline = FraudDetectionPipeline(config=FraudConfig(db_path=tmp_path / "custom.db"))
    decisions = pipeline.run_csv(custom_csv)
    assert len(decisions) == 2
    assert decisions[0].action == "APPROVE"
    assert decisions[1].impossible_travel is True
    assert decisions[1].action == "BLOCK"


def test_partitioned_broker_preserves_per_user_order() -> None:
    broker = PartitionedEventBroker(num_partitions=4)
    seen: list[tuple[str, int]] = []

    def handler(msg: tuple[str, int]) -> None:
        seen.append(msg)

    broker.subscribe("tx_topic", handler)
    for i in range(15):
        broker.publish("tx_topic", ("USER-A", i), key="USER-A")
        broker.publish("tx_topic", ("USER-B", i), key="USER-B")

    assert broker.wait_until_drained(timeout=5.0)
    broker.close()

    seq_a = [idx for u, idx in seen if u == "USER-A"]
    seq_b = [idx for u, idx in seen if u == "USER-B"]
    assert seq_a == list(range(15))
    assert seq_b == list(range(15))
