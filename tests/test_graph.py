"""Unit test per il Pilastro 1: TemporalTransactionGraph senza data leakage."""

from datetime import datetime, timedelta

from fraud_engine.graph import TemporalTransactionGraph


def test_aml_cycle_zero_lookahead_leakage() -> None:
    graph = TemporalTransactionGraph(aml_window_hours=72.0, aml_min_edge_amount=100.0)
    t0 = datetime(2026, 5, 15, 10, 0, 0)

    # A -> B: nessun ciclo esiste ancora
    r1 = graph.ingest_and_analyze("IBAN-A", "IBAN-B", 4000.0, t0, "tx-1")
    assert r1.pattern == "NONE"
    assert r1.graph_score == 0.0

    # B -> C: nessun ciclo chiuso ancora
    r2 = graph.ingest_and_analyze("IBAN-B", "IBAN-C", 3950.0, t0 + timedelta(minutes=5), "tx-2")
    assert r2.pattern == "NONE"
    assert r2.graph_score == 0.0

    # C -> A: ora l'anello A -> B -> C -> A si chiude!
    r3 = graph.ingest_and_analyze("IBAN-C", "IBAN-A", 3900.0, t0 + timedelta(minutes=10), "tx-3")
    assert r3.pattern == "AML_CYCLE"
    assert r3.graph_score == 1.0
    assert r3.cycle_nodes[0] == "IBAN-C" and r3.cycle_nodes[-1] == "IBAN-C"


def test_fan_out_and_fan_in_detection() -> None:
    graph = TemporalTransactionGraph(fan_window_hours=1.0, fan_out_threshold=5, fan_in_threshold=5)
    t0 = datetime(2026, 5, 15, 12, 0, 0)

    last_out = None
    for idx in range(5):
        last_out = graph.ingest_and_analyze(
            "SRC-SMURF", f"DST-{idx}", 300.0, t0 + timedelta(minutes=idx), f"fo-{idx}"
        )
    assert last_out is not None
    assert last_out.pattern == "FAN_OUT"
    assert last_out.graph_score >= 0.85

    last_in = None
    for idx in range(5):
        last_in = graph.ingest_and_analyze(
            f"SRC-{idx}", "MULE-TARGET", 450.0, t0 + timedelta(minutes=idx), f"fi-{idx}"
        )
    assert last_in is not None
    assert last_in.pattern == "FAN_IN"
    assert last_in.graph_score >= 0.80
