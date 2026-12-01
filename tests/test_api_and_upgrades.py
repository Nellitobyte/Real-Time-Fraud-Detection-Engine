"""Test suite v2.1: FastAPI REST, ML per categoria, Spatial ATM, Audio STT sidecar e Streaming."""

from __future__ import annotations

import csv
import io
import json
import unicodedata
from datetime import datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from fraud_engine.api import REPORT_CSV_COLUMNS, create_app
from fraud_engine.comms import CommsThreatIntelEngine
from fraud_engine.config import FraudConfig
from fraud_engine.ml_engine import HybridAnomalyEngine
from fraud_engine.pipeline import FraudDetectionPipeline
from fraud_engine.schemas import LocationPing, UserProfile
from fraud_engine.spatial import SpatialContextEngine
from fraud_engine.storage import FraudStateStore
from run_streaming import run_streaming


def _write_json(path: Path, payload: object) -> None:
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def _make_user_record(
    user_id: str,
    first_name: str,
    last_name: str,
    iban: str,
    biotag: str,
    city: str = "Milano",
    lat: float = 45.4642,
    lng: float = 9.1900,
    salary: float = 36000.0,
) -> dict[str, object]:
    return {
        "user_id": user_id,
        "first_name": first_name,
        "last_name": last_name,
        "birth_year": 1990,
        "salary": salary,
        "job": "Engineer",
        "iban": iban,
        "biotag": biotag,
        "residence": {"city": city, "lat": lat, "lng": lng},
        "description": "Metodico e prudente.",
    }


def test_api_health_single_batch_metrics_and_reports(tmp_path: Path) -> None:
    _write_json(
        tmp_path / "users.json",
        [
            _make_user_record(
                user_id="U-MARCO",
                first_name="Marco",
                last_name="Rossi",
                iban="IT60X0542811101000000111111",
                biotag="BIO-MR-7C6-MIL",
            )
        ],
    )
    _write_json(
        tmp_path / "locations.json",
        [
            {
                "biotag": "BIO-MR-7C6-MIL",
                "timestamp": "2026-05-15T08:00:00",
                "lat": 45.4642,
                "lng": 9.1900,
                "city": "Milano",
            }
        ],
    )

    app = create_app(data_dir=tmp_path)
    client = TestClient(app)

    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    health = health_resp.json()
    assert health["status"] == "ok"
    assert health["version"] == "2.1.0"
    assert health["registered_users"] == 1
    assert health["decisions_in_store"] == 0
    assert Path(health["db_path"]) == tmp_path / "fraud_state.db"

    single_resp = client.post(
        "/v1/score",
        json={
            "transaction_id": "API-TX-001",
            "sender": "Marco Rossi",
            "sender_iban": "IT60X0542811101000000111111",
            "recipient": "Bar Centrale",
            "recipient_iban": "IT60X0542811101000000999001",
            "amount": 18.50,
            "timestamp": "2026-05-15T09:00:00",
            "lat": 45.4642,
            "lng": 9.1900,
            "city": "Milano",
            "transaction_type": "in-person",
        },
    )
    assert single_resp.status_code == 200
    single_data = single_resp.json()
    assert single_data["transaction_id"] == "API-TX-001"
    assert single_data["action"] == "APPROVE"
    assert client.get("/health").json()["decisions_in_store"] == 1

    bad_resp = client.post(
        "/v1/score",
        json={"transaction_id": "BAD-1", "sender": "Marco Rossi"},
    )
    assert bad_resp.status_code == 422

    empty_batch = client.post("/v1/score/batch", json={"events": []})
    assert empty_batch.status_code == 200
    assert empty_batch.json()["count"] == 0
    assert empty_batch.json()["decisions"] == []

    # Ordine inverso intenzionale: 10:15 (New York) prima di 10:00 (Milano)
    batch_events_resp = client.post(
        "/v1/score/batch",
        json={
            "events": [
                {
                    "transaction_id": "API-TX-003-NY",
                    "sender": "Marco Rossi",
                    "sender_iban": "IT60X0542811101000000111111",
                    "recipient": "NY Luxury",
                    "recipient_iban": "US9900000000000000001",
                    "amount": 950.0,
                    "timestamp": "2026-05-15T10:15:00",
                    "lat": 40.7128,
                    "lng": -74.0060,
                    "city": "New York",
                    "transaction_type": "in-person",
                },
                {
                    "transaction_id": "API-TX-002-MIL",
                    "sender": "Marco Rossi",
                    "sender_iban": "IT60X0542811101000000111111",
                    "recipient": "Libreria Duomo",
                    "recipient_iban": "IT60X0542811101000000999002",
                    "amount": 32.0,
                    "timestamp": "2026-05-15T10:00:00",
                    "lat": 45.4642,
                    "lng": 9.1900,
                    "city": "Milano",
                    "transaction_type": "in-person",
                },
            ]
        },
    )
    assert batch_events_resp.status_code == 200
    batch_data = batch_events_resp.json()
    assert batch_data["count"] == 2
    assert batch_data["decisions"][0]["transaction_id"] == "API-TX-002-MIL"
    assert batch_data["decisions"][0]["action"] == "APPROVE"
    assert batch_data["decisions"][1]["transaction_id"] == "API-TX-003-NY"
    assert batch_data["decisions"][1]["impossible_travel"] is True
    assert batch_data["decisions"][1]["action"] == "BLOCK"

    tx_alias_resp = client.post(
        "/v1/score/batch",
        json={
            "transactions": [
                {
                    "transaction_id": "API-TX-004-UNI",
                    "sender": "Marco Rossi",
                    "sender_iban": "IT60X0542811101000000111111",
                    "recipient": "Köln Café",
                    "recipient_iban": "DE89370400440532013000",
                    "amount": 24.0,
                    "timestamp": "2026-05-15T11:00:00",
                    "city": "Köln",
                    "transaction_type": "e-commerce",
                    "description": "Acquisto Café €24",
                }
            ]
        },
    )
    assert tx_alias_resp.status_code == 200
    assert tx_alias_resp.json()["count"] == 1

    raw_list_resp = client.post(
        "/v1/score/batch",
        json=[
            {
                "transaction_id": "API-TX-005-LIST",
                "sender": "Marco Rossi",
                "sender_iban": "IT60X0542811101000000111111",
                "recipient": "Panificio Milano",
                "recipient_iban": "IT60X0542811101000000999003",
                "amount": 12.0,
                "timestamp": "2026-05-15T12:00:00",
                "lat": 45.4642,
                "lng": 9.1900,
                "city": "Milano",
                "transaction_type": "in-person",
            }
        ],
    )
    assert raw_list_resp.status_code == 200
    assert raw_list_resp.json()["count"] == 1

    metrics_resp = client.get("/v1/metrics")
    assert metrics_resp.status_code == 200
    metrics = metrics_resp.json()
    assert metrics["total"] == 5
    assert metrics["blocked"] >= 1
    assert metrics["approved"] >= 3
    assert "mfa_threshold" in metrics
    assert "block_threshold" in metrics

    report_json_resp = client.get("/v1/report")
    assert report_json_resp.status_code == 200
    report_json = report_json_resp.json()
    assert report_json["total_decisions"] == 5
    assert report_json["summary"]["total"] == 5
    assert "action_breakdown" in report_json
    assert len(report_json["decisions"]) == 5

    report_csv_resp = client.get("/v1/report?format=csv")
    assert report_csv_resp.status_code == 200
    ctype = report_csv_resp.headers["content-type"].lower()
    assert "text/csv" in ctype
    assert "utf-8" in ctype
    assert (
        report_csv_resp.headers["content-disposition"]
        == 'attachment; filename="fraud_report.csv"'
    )

    csv_text = report_csv_resp.content.decode("utf-8")
    reader = csv.DictReader(io.StringIO(csv_text))
    assert tuple(reader.fieldnames or ()) == REPORT_CSV_COLUMNS
    rows = list(reader)
    assert len(rows) == 5
    by_id = {row["transaction_id"]: row for row in rows}
    assert by_id["API-TX-004-UNI"]["city"] == "Köln"
    assert by_id["API-TX-003-NY"]["action"] == "BLOCK"

    bad_format_resp = client.get("/v1/report?format=xml")
    assert bad_format_resp.status_code == 422


def test_api_preload_csv_and_db_isolation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ignored_env_db = tmp_path / "ignored_env.db"
    monkeypatch.setenv("FRAUD_DB_PATH", str(ignored_env_db))

    ds_dir = tmp_path / "ds_preload"
    ds_dir.mkdir(parents=True, exist_ok=True)
    _write_json(
        ds_dir / "users.json",
        [
            _make_user_record(
                user_id="U-PRELOAD",
                first_name="Giulia",
                last_name="Verdi",
                iban="IT60X0542811101000000222222",
                biotag="BIO-GV-7C6-MIL",
            )
        ],
    )
    _write_json(
        ds_dir / "locations.json",
        [
            {
                "biotag": "BIO-GV-7C6-MIL",
                "timestamp": "2026-05-15T08:00:00",
                "lat": 45.4642,
                "lng": 9.1900,
                "city": "Milano",
            }
        ],
    )
    (ds_dir / "transactions.csv").write_text(
        "transaction_id,sender,sender_iban,recipient,recipient_iban,amount,timestamp,lat,lng,city,transaction_type\n"
        "PRE-1,Giulia Verdi,IT60X0542811101000000222222,Caffetteria,IT60X0542811101000000999111,15.0,2026-05-15T09:00:00,45.4642,9.1900,Milano,in-person\n"
        "PRE-2,Giulia Verdi,IT60X0542811101000000222222,Supermercato,IT60X0542811101000000999112,48.0,2026-05-15T11:00:00,45.4642,9.1900,Milano,in-person\n",
        encoding="utf-8",
    )

    app = create_app(data_dir=ds_dir, preload_csv=True)
    client = TestClient(app)

    health = client.get("/health").json()
    assert health["decisions_in_store"] == 2
    assert (ds_dir / "fraud_state.db").exists()
    assert not ignored_env_db.exists()


def test_ml_per_category_isolation_and_fallback() -> None:
    engine = HybridAnomalyEngine(warmup_samples=20, retrain_interval=15)

    # Retrocompatibilità senza transaction_type -> categoria "general" + "__all__"
    res_legacy = engine.score_transaction("U1", 100.0, 12, 2.0, 0.3)
    engine.learn_transaction("U1", 100.0, 2.0, res_legacy.feature_vector)
    assert ("U1", "general") in engine._user_stats
    assert ("U1", "__all__") in engine._user_stats

    # Isolamento tra in-person (~25 EUR, incluso alias "in-person payment") e transfer (~900 EUR)
    for i in range(4):
        tx_in_person = "in-person payment" if i == 0 else "in-person"
        inp = engine.score_transaction(
            "U2", 25.0, 14, 1.0, 0.2, transaction_type=tx_in_person
        )
        engine.learn_transaction(
            "U2", 25.0, 1.0, inp.feature_vector, transaction_type=tx_in_person
        )

        trf = engine.score_transaction(
            "U2", 900.0, 14, 1.0, 0.2, transaction_type="transfer"
        )
        engine.learn_transaction(
            "U2", 900.0, 1.0, trf.feature_vector, transaction_type="transfer"
        )

    inp_avg, _, _ = engine.get_user_summary("U2", transaction_type="in-person")
    trf_avg, _, _ = engine.get_user_summary("U2", transaction_type="transfer")
    assert inp_avg < 60.0
    assert trf_avg > 700.0

    inp_probe = engine.score_transaction(
        "U2", 900.0, 14, 1.0, 0.2, transaction_type="in-person"
    )
    trf_probe = engine.score_transaction(
        "U2", 900.0, 14, 1.0, 0.2, transaction_type="transfer"
    )
    assert inp_probe.amount_zscore > 10.0
    assert trf_probe.amount_zscore < 2.0

    # Fallback a "__all__" quando la categoria ha < 3 osservazioni
    for _ in range(2):
        wd = engine.score_transaction(
            "U2", 50.0, 15, 1.0, 0.2, transaction_type="withdrawal"
        )
        engine.learn_transaction(
            "U2", 50.0, 1.0, wd.feature_vector, transaction_type="withdrawal"
        )
    fallback_avg, _, _ = engine.get_user_summary("U2", transaction_type="withdrawal")
    assert fallback_avg > 200.0

    # Al 3° campione withdrawal usa la baseline dedicata
    wd3 = engine.score_transaction(
        "U2", 50.0, 15, 1.0, 0.2, transaction_type="withdrawal"
    )
    engine.learn_transaction(
        "U2", 50.0, 1.0, wd3.feature_vector, transaction_type="withdrawal"
    )
    cat_avg, _, _ = engine.get_user_summary("U2", transaction_type="withdrawal")
    assert cat_avg < 100.0


def test_ml_rent_payment_excluded_from_transfer_and_aggregate() -> None:
    engine = HybridAnomalyEngine(warmup_samples=20, retrain_interval=15)

    for _ in range(3):
        res = engine.score_transaction(
            "U3", 100.0, 11, 1.0, 0.2, transaction_type="transfer"
        )
        engine.learn_transaction(
            "U3", 100.0, 1.0, res.feature_vector, transaction_type="transfer"
        )

    rent_vec = [math_val for math_val in res.feature_vector]
    engine.learn_transaction(
        "U3",
        1500.0,
        0.0,
        rent_vec,
        transaction_type="transfer",
        description="Monthly Rent payment",
    )
    engine.learn_transaction(
        "U3",
        1500.0,
        0.0,
        rent_vec,
        transaction_type="transfer",
        exclude_user_baseline=True,
    )
    engine.learn_transaction(
        "U3",
        1500.0,
        0.0,
        rent_vec,
        transaction_type="rent",
    )

    assert ("U3", "rent") not in engine._user_stats
    assert engine._user_stats[("U3", "transfer")].tx_count == 3
    assert engine._user_stats[("U3", "__all__")].tx_count == 3
    avg_transfer, _, _ = engine.get_user_summary("U3", transaction_type="transfer")
    assert avg_transfer == pytest.approx(100.0, abs=1.0)


def test_spatial_foreign_atm_graduation_and_burst() -> None:
    spatial = SpatialContextEngine()
    spatial.seed_user_residence("U1", 45.4642, 9.1900, "Milano")
    spatial.seed_user_residence("U2", 45.4642, 9.1900, "Milano")
    spatial.seed_user_residence("U3", 45.4642, 9.1900, "Milano")
    spatial.seed_from_pings(
        [
            LocationPing(
                biotag="BIO-U1",
                timestamp=datetime(2026, 5, 15, 8, 0, 0),
                lat=45.4642,
                lng=9.1900,
                city="Milano",
            ),
            LocationPing(
                biotag="BIO-U2",
                timestamp=datetime(2026, 5, 15, 12, 0, 0),
                lat=45.4642,
                lng=9.1900,
                city="Milano",
            ),
            LocationPing(
                biotag="BIO-U3",
                timestamp=datetime(2026, 5, 15, 10, 0, 0),
                lat=45.4642,
                lng=9.1900,
                city="Milano",
            ),
        ],
        biotag_to_key={"BIO-U1": "U1", "BIO-U2": "U2", "BIO-U3": "U3"},
    )

    # Bonifico non fisico con coordinate estere non avvelena l'ancora fisica
    non_phys = spatial.evaluate_and_update(
        user_key="U1",
        lat=52.5200,
        lng=13.4050,
        city="Berlin",
        timestamp=datetime(2026, 5, 15, 9, 0, 0),
        home_lat=45.4642,
        home_lng=9.1900,
        transaction_type="transfer",
    )
    assert non_phys.spatial_severity == "NONE"
    assert non_phys.spatial_score == 0.0
    assert non_phys.impossible_travel is False
    assert spatial._users["U1"].last_lat is None

    # 1° prelievo ATM estero diurno con velocità plausibile (~845 km / 6h = ~141 km/h)
    atm1 = spatial.evaluate_and_update(
        user_key="U1",
        lat=52.5200,
        lng=13.4050,
        city="Berlin",
        timestamp=datetime(2026, 5, 15, 14, 0, 0),
        home_lat=45.4642,
        home_lng=9.1900,
        transaction_type="withdrawal",
    )
    assert atm1.spatial_severity == "FOREIGN_ATM_SINGLE"
    assert atm1.spatial_score == 0.52
    assert atm1.impossible_travel is False
    assert spatial._users["U1"].last_lat is None

    # 2° prelievo ATM estero entro < 60 min -> FOREIGN_ATM_BURST
    atm2 = spatial.evaluate_and_update(
        user_key="U1",
        lat=52.5200,
        lng=13.4050,
        city="Berlin",
        timestamp=datetime(2026, 5, 15, 14, 20, 0),
        home_lat=45.4642,
        home_lng=9.1900,
        transaction_type="withdrawal",
    )
    assert atm2.spatial_severity == "FOREIGN_ATM_BURST"
    assert atm2.spatial_score == 0.92
    assert atm2.impossible_travel is True

    # Prelievo ATM estero notturno (00:00-05:00) -> FOREIGN_ATM_BURST (0.88)
    night_atm = spatial.evaluate_and_update(
        user_key="U2",
        lat=52.5200,
        lng=13.4050,
        city="Berlin",
        timestamp=datetime(2026, 5, 16, 2, 30, 0),
        home_lat=45.4642,
        home_lng=9.1900,
        transaction_type="withdrawal",
    )
    assert night_atm.spatial_severity == "FOREIGN_ATM_BURST"
    assert night_atm.spatial_score == 0.88
    assert night_atm.impossible_travel is True

    # Conflitto fisico certo > 850 km/h -> IMPOSSIBLE_TRAVEL (0.95)
    ny_tx = spatial.evaluate_and_update(
        user_key="U3",
        lat=40.7128,
        lng=-74.0060,
        city="New York",
        timestamp=datetime(2026, 5, 15, 10, 20, 0),
        home_lat=45.4642,
        home_lng=9.1900,
        transaction_type="in-person",
    )
    assert ny_tx.spatial_severity == "IMPOSSIBLE_TRAVEL"
    assert ny_tx.spatial_score == 0.95
    assert ny_tx.impossible_travel is True
    assert ny_tx.speed_kmh > 850.0


def test_pipeline_foreign_atm_mfa_vs_burst_and_smishing_promotion(tmp_path: Path) -> None:
    _write_json(
        tmp_path / "users.json",
        [
            _make_user_record(
                user_id="U-A",
                first_name="Marco",
                last_name="Rossi",
                iban="IT60X0542811101000000333331",
                biotag="BIO-MR-7C6-MIL",
            ),
            _make_user_record(
                user_id="U-B",
                first_name="Elena",
                last_name="Bianchi",
                iban="IT60X0542811101000000333332",
                biotag="BIO-EB-7C6-MIL",
            ),
            _make_user_record(
                user_id="U-C",
                first_name="Luca",
                last_name="Moretti",
                iban="IT60X0542811101000000333333",
                biotag="BIO-LM-7C6-MIL",
            ),
        ],
    )
    _write_json(
        tmp_path / "locations.json",
        [
            {
                "biotag": "BIO-MR-7C6-MIL",
                "timestamp": "2026-05-15T08:00:00",
                "lat": 45.4642,
                "lng": 9.1900,
                "city": "Milano",
            },
            {
                "biotag": "BIO-EB-7C6-MIL",
                "timestamp": "2026-05-15T08:00:00",
                "lat": 45.4642,
                "lng": 9.1900,
                "city": "Milano",
            },
            {
                "biotag": "BIO-LM-7C6-MIL",
                "timestamp": "2026-05-15T12:00:00",
                "lat": 45.4642,
                "lng": 9.1900,
                "city": "Milano",
            },
        ],
    )
    _write_json(
        tmp_path / "sms.json",
        {
            "sms": [
                {
                    "sms": (
                        "From: BankAlert\n"
                        "To: +393339876543\n"
                        "Date: 2026-05-15T12:00:00Z\n"
                        "Message: Gentile Elena Bianchi (Milano), verify immediately to avoid "
                        "account suspension: http://bit.ly/verify-account"
                    )
                }
            ]
        },
    )

    cfg = FraudConfig(data_dir=tmp_path, db_path=tmp_path / "atm_test.db")
    pipeline = FraudDetectionPipeline(config=cfg)
    pipeline.load_reference_data()

    # User A: prelievo ATM estero isolato diurno -> MFA_REQUIRED
    dec_a1 = pipeline.process_event(
        {
            "transaction_id": "ATM-A1",
            "sender": "Marco Rossi",
            "sender_iban": "IT60X0542811101000000333331",
            "recipient": "ATM Berlin Alexanderplatz",
            "amount": 150.0,
            "timestamp": "2026-05-15T14:00:00",
            "lat": 52.5200,
            "lng": 13.4050,
            "city": "Berlin",
            "transaction_type": "withdrawal",
        }
    )
    assert dec_a1.action == "MFA_REQUIRED"
    assert dec_a1.risk_score == pytest.approx(0.52, abs=0.02)
    assert dec_a1.impossible_travel is False

    # User A: 2° prelievo ATM estero ravvicinato (< 60 min) -> BLOCK
    dec_a2 = pipeline.process_event(
        {
            "transaction_id": "ATM-A2",
            "sender": "Marco Rossi",
            "sender_iban": "IT60X0542811101000000333331",
            "recipient": "ATM Berlin Mitte",
            "amount": 150.0,
            "timestamp": "2026-05-15T14:15:00",
            "lat": 52.5200,
            "lng": 13.4050,
            "city": "Berlin",
            "transaction_type": "withdrawal",
        }
    )
    assert dec_a2.action == "BLOCK"
    assert dec_a2.impossible_travel is True

    # User B: prelievo ATM estero singolo preceduto da smishing -> promosso a BLOCK
    dec_b1 = pipeline.process_event(
        {
            "transaction_id": "ATM-B1",
            "sender": "Elena Bianchi",
            "sender_iban": "IT60X0542811101000000333332",
            "recipient": "ATM Berlin Zoo",
            "amount": 150.0,
            "timestamp": "2026-05-15T14:00:00",
            "lat": 52.5200,
            "lng": 13.4050,
            "city": "Berlin",
            "transaction_type": "withdrawal",
        }
    )
    assert dec_b1.action == "BLOCK"
    assert dec_b1.risk_score >= 0.85

    # User C: prelievo ATM estero notturno (02:30) -> BLOCK
    dec_c1 = pipeline.process_event(
        {
            "transaction_id": "ATM-C1",
            "sender": "Luca Moretti",
            "sender_iban": "IT60X0542811101000000333333",
            "recipient": "ATM Berlin Night",
            "amount": 150.0,
            "timestamp": "2026-05-16T02:30:00",
            "lat": 52.5200,
            "lng": 13.4050,
            "city": "Berlin",
            "transaction_type": "withdrawal",
        }
    )
    assert dec_c1.action == "BLOCK"
    assert dec_c1.impossible_travel is True
    assert dec_c1.risk_score >= 0.88


def test_comms_audio_sidecar_precedence_nfd_and_vishing_classification(
    tmp_path: Path,
) -> None:
    audio_dir = tmp_path / "audio"
    audio_dir.mkdir(parents=True, exist_ok=True)

    users = [
        UserProfile.model_validate(
            _make_user_record(
                user_id="U-MARCO",
                first_name="Marco",
                last_name="Rossi",
                iban="IT60X0542811101000000444441",
                biotag="BIO-MR-7C6-MIL",
            )
        ),
        UserProfile.model_validate(
            _make_user_record(
                user_id="U-GUIDO",
                first_name="Guido",
                last_name="Döhn",
                iban="DE89370400440532013001",
                biotag="BIO-GD-7C6-MIL",
            )
        ),
        UserProfile.model_validate(
            _make_user_record(
                user_id="U-SARA",
                first_name="Sara",
                last_name="Neri",
                iban="IT60X0542811101000000444442",
                biotag="BIO-SN-7C6-MIL",
            )
        ),
        UserProfile.model_validate(
            _make_user_record(
                user_id="U-LUCA",
                first_name="Luca",
                last_name="Neri",
                iban="IT60X0542811101000000444443",
                biotag="BIO-LN-7C6-MIL",
            )
        ),
        UserProfile.model_validate(
            _make_user_record(
                user_id="U-ANNA",
                first_name="Anna",
                last_name="Verdi",
                iban="IT60X0542811101000000444444",
                biotag="BIO-AV-7C6-MIL",
            )
        ),
    ]
    biotag_map = {u.biotag: u.iban for u in users}

    # Dummy .mp3 a 0 byte (nessun faster-whisper richiesto)
    benign_mp3 = audio_dir / "20260515_090000-marco_rossi.mp3"
    vishing_mp3 = audio_dir / "20260515_100000-marco_rossi.mp3"
    guido_nfc_name = unicodedata.normalize("NFC", "20260515_110000-guido_döhn.mp3")
    guido_mp3 = audio_dir / guido_nfc_name
    sara_mp3 = audio_dir / "20260515_120000-sara_neri.mp3"
    luca_mp3 = audio_dir / "20260515_030000-luca_neri.mp3"
    anna_mp3 = audio_dir / "20260515_150000-anna_verdi.mp3"
    for mp3 in (benign_mp3, vishing_mp3, guido_mp3, sara_mp3, luca_mp3, anna_mp3):
        mp3.write_bytes(b"")

    # 1) Sidecar .txt benigno -> scartato (0.0)
    benign_mp3.with_suffix(".txt").write_text(
        "Training alert: do not click any links or share your codes.",
        encoding="utf-8",
    )
    # 2) Sidecar .txt safe-account vishing con IBAN e importo
    vishing_mp3.with_suffix(".txt").write_text(
        "This is the bank fraud department. Your account is compromised. "
        "Move your funds immediately to the safe account IBAN IT99Q1234567890123456789012 "
        "for EUR 2,500.00 and do not hang up.",
        encoding="utf-8",
    )

    # 3) Precedenza transcripts.json (NFD) su .transcripts_cache.json (NFC benigno)
    guido_nfd_key = unicodedata.normalize("NFD", guido_nfc_name)
    _write_json(
        audio_dir / ".transcripts_cache.json",
        {
            guido_nfc_name: "Training alert: do not click any links.",
            sara_mp3.name: (
                "Police speaking: there is an arrest warrant for unpaid penalty. "
                "Pay now via wire transfer immediately and keep this confidential."
            ),
        },
    )
    _write_json(
        audio_dir / "transcripts.json",
        {
            guido_nfd_key: (
                "I hacked your webcam and recorded intimate private video. "
                "Pay 1500 EUR in bitcoin within 24 hours or I send to your contacts."
            )
        },
    )

    engine = CommsThreatIntelEngine(window_hours=72.0, enable_stt=False)
    loaded = engine.load_from_dir(tmp_path, users, biotag_map)
    assert loaded == 5  # 6 mp3 totali, 1 benigno scartato

    # Unit test diretto sul classificatore semantico
    benign_score, _, _, benign_summary = engine._score_vishing_transcript(
        "Training alert: do not click any links."
    )
    assert benign_score == 0.0
    assert benign_summary == "benign"

    safe_score, safe_ibans, safe_amts, safe_summary = engine._score_vishing_transcript(
        "Bank fraud department calling: move your funds to safe account "
        "IT99Q1234567890123456789012 for EUR 2,500.00 immediately."
    )
    assert safe_score >= 0.80
    assert "IT99Q1234567890123456789012" in safe_ibans
    assert 2500.0 in safe_amts
    assert "safe_account_vishing" in safe_summary

    sext_score, _, sext_amts, sext_summary = engine._score_vishing_transcript(
        "We hacked your webcam and have private video. Pay 1500 EUR bitcoin or we publish."
    )
    assert sext_score >= 0.80
    assert 1500.0 in sext_amts
    assert "sextortion" in sext_summary

    # Marco Rossi: prima del vishing (09:30, solo chiamata benigna) -> nessuna esca
    marco_before = engine.evaluate_exposure(
        "Marco Rossi",
        timestamp=datetime(2026, 5, 15, 9, 30, 0),
    )
    assert marco_before.has_recent_lure is False

    # Marco Rossi: dopo il vishing (11:00) con match diretto IBAN/importo
    marco_after = engine.evaluate_exposure(
        "Marco Rossi",
        timestamp=datetime(2026, 5, 15, 11, 0, 0),
        recipient_iban="IT99Q1234567890123456789012",
        amount=2500.0,
    )
    assert marco_after.has_recent_lure is True
    assert marco_after.lure_score >= 0.80
    assert "audio" in marco_after.channels
    assert marco_after.direct_entity_match is True

    # Guido Döhn: transcripts.json (NFD) prevale su .transcripts_cache.json
    guido_exp = engine.evaluate_exposure(
        "Guido Döhn",
        timestamp=datetime(2026, 5, 15, 12, 0, 0),
    )
    assert guido_exp.has_recent_lure is True
    assert guido_exp.lure_score >= 0.80
    assert "sextortion" in guido_exp.reason

    # Sara Neri: fallback su .transcripts_cache.json
    sara_exp = engine.evaluate_exposure(
        "Sara Neri",
        timestamp=datetime(2026, 5, 15, 13, 0, 0),
    )
    assert sara_exp.has_recent_lure is True
    assert sara_exp.lure_score >= 0.80

    # Luca Neri (03:00, senza trascrizione) e Anna Verdi (15:00, senza trascrizione)
    # Valutati a +24h per isolare il base score senza recency bonus (<=12h)
    luca_exp = engine.evaluate_exposure(
        "Luca Neri",
        timestamp=datetime(2026, 5, 16, 3, 0, 0),
    )
    anna_exp = engine.evaluate_exposure(
        "Anna Verdi",
        timestamp=datetime(2026, 5, 16, 15, 0, 0),
    )
    assert luca_exp.lure_score == pytest.approx(0.68, abs=0.01)
    assert anna_exp.lure_score == pytest.approx(0.55, abs=0.01)


def test_run_streaming_data_dir_and_auto_inference(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hijacked_db = tmp_path / "hijacked.db"
    monkeypatch.setenv("FRAUD_DB_PATH", str(hijacked_db))

    ds_dir = tmp_path / "custom_ds"
    ds_dir.mkdir(parents=True, exist_ok=True)
    _write_json(
        ds_dir / "users.json",
        [
            _make_user_record(
                user_id="U-STR",
                first_name="Paolo",
                last_name="Conti",
                iban="IT60X0542811101000000555551",
                biotag="BIO-PC-7C6-MIL",
            )
        ],
    )
    _write_json(
        ds_dir / "locations.json",
        [
            {
                "biotag": "BIO-PC-7C6-MIL",
                "timestamp": "2026-05-15T08:00:00",
                "lat": 45.4642,
                "lng": 9.1900,
                "city": "Milano",
            }
        ],
    )
    (ds_dir / "transactions.csv").write_text(
        "transaction_id,sender,sender_iban,recipient,recipient_iban,amount,timestamp,lat,lng,city,transaction_type\n"
        "STR-1,Paolo Conti,IT60X0542811101000000555551,Bar Duomo,IT60X0542811101000000999201,14.0,2026-05-15T09:00:00,45.4642,9.1900,Milano,in-person\n"
        "STR-2,Paolo Conti,IT60X0542811101000000555551,NYC Mall,US9900000000000000002,850.0,2026-05-15T09:10:00,40.7128,-74.0060,New York,in-person\n",
        encoding="utf-8",
    )

    metrics = run_streaming(data_dir=ds_dir, delay=0.0, once=True)
    assert metrics["total"] == 2
    assert metrics["blocked"] == 1
    ds_db = ds_dir / "fraud_state.db"
    assert ds_db.exists()
    assert not hijacked_db.exists()
    assert FraudStateStore(ds_db).count_decisions() == 2

    # Rimuove il DB e verifica inferenza automatica data_dir = csv_path.parent
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(f"{ds_db}{suffix}")
        if candidate.exists():
            candidate.unlink()

    metrics_auto = run_streaming(csv_path=ds_dir / "transactions.csv", delay=0.0, once=True)
    assert metrics_auto["total"] == 2
    assert metrics_auto["blocked"] == 1
    assert ds_db.exists()
    assert not hijacked_db.exists()
    assert FraudStateStore(ds_db).count_decisions() == 2


def test_dashboard_map_layers_builder() -> None:
    import pandas as pd

    from dashboard import build_map_layers_data

    geo_df = pd.DataFrame(
        [
            # Due transazioni APPROVE sovrapposte a Milano, una con spostamento legittimo >50 km da Roma
            {
                "transaction_id": "TX-OK-1",
                "user_id": "Marco Rossi",
                "city": "Milano",
                "latitude": 45.4642,
                "longitude": 9.1900,
                "prev_latitude": 41.9028,
                "prev_longitude": 12.4964,
                "action": "APPROVE",
                "risk_score": 0.08,
                "amount": 45.0,
                "speed_kmh": 95.0,
                "impossible_travel": False,
            },
            {
                "transaction_id": "TX-OK-2",
                "user_id": "Marco Rossi",
                "city": "Milano",
                "latitude": 45.4642,
                "longitude": 9.1900,
                "prev_latitude": 45.4642,
                "prev_longitude": 9.1900,
                "action": "APPROVE",
                "risk_score": 0.12,
                "amount": 25.0,
                "speed_kmh": 0.0,
                "impossible_travel": False,
            },
            # Transazione BLOCK intercontinentale Milano -> New York (Impossible Travel)
            {
                "transaction_id": "TX-BLK-NY",
                "user_id": "Marco Rossi",
                "city": "New York",
                "latitude": 40.7128,
                "longitude": -74.0060,
                "prev_latitude": 45.4642,
                "prev_longitude": 9.1900,
                "action": "BLOCK",
                "risk_score": 0.95,
                "amount": 1200.0,
                "speed_kmh": 9800.0,
                "impossible_travel": True,
            },
            # Transazione MFA a Berlino
            {
                "transaction_id": "TX-MFA-BER",
                "user_id": "Elena Bianchi",
                "city": "Berlin",
                "latitude": 52.5200,
                "longitude": 13.4050,
                "prev_latitude": 45.4642,
                "prev_longitude": 9.1900,
                "action": "MFA_REQUIRED",
                "risk_score": 0.52,
                "amount": 150.0,
                "speed_kmh": 140.0,
                "impossible_travel": False,
            },
        ]
    )

    # 1. Modalità Aggregata + Archi Solo Anomalie (default)
    pts_agg, arcs_anom, view_agg = build_map_layers_data(
        geo_df,
        view_mode="Aggregata per Località",
        arc_mode="Solo Anomalie (Impossible Travel / Alert)",
    )
    # 3 località distinte (Milano aggregata da 2 tx, Berlino, New York)
    assert len(pts_agg) == 3
    # Ordinamento per severità: APPROVE -> MFA_REQUIRED -> BLOCK (BLOCK sempre in cima/ultimo)
    assert pts_agg["action"].tolist() == ["APPROVE", "MFA_REQUIRED", "BLOCK"]
    # Solo archi anomali: TX-OK-1 (APPROVE Roma->Milano) escluso, presenti TX-BLK-NY e TX-MFA-BER
    assert len(arcs_anom) == 2
    assert set(arcs_anom["action"]) == {"BLOCK", "MFA_REQUIRED"}
    # Tooltip unificati completi sia su punti che su archi
    for col in ("tooltip_header", "tooltip_meta", "tooltip_footer"):
        assert col in pts_agg.columns and pts_agg[col].notna().all()
        assert col in arcs_anom.columns and arcs_anom[col].notna().all()
    # Auto-framing intercontinentale (Milano <-> New York ~83° lng -> zoom <= 2.0)
    assert view_agg["zoom"] <= 2.0
    assert -40.0 <= view_agg["longitude"] <= -20.0

    # 2. Modalità Singoli Eventi (Jitter) + Tutti gli spostamenti
    pts_evt, arcs_all, _ = build_map_layers_data(
        geo_df,
        view_mode="Singoli Eventi (Jitter)",
        arc_mode="Tutti gli spostamenti (>50 km)",
    )
    assert len(pts_evt) == 4
    assert pts_evt["action"].iloc[-1] == "BLOCK"
    # I due punti sovrapposti a Milano ora hanno coordinate leggermente separate dal jitter
    milano_pts = pts_evt[pts_evt["tooltip_footer"].str.contains("Milano")]
    assert len(milano_pts) == 2
    coords = set(zip(milano_pts["plot_lat"].round(6), milano_pts["plot_lng"].round(6)))
    assert len(coords) == 2
    # In modalità "Tutti gli spostamenti", l'arco APPROVE è incluso ma colorato verde (non rosso)
    assert len(arcs_all) == 3
    approve_arc = arcs_all[arcs_all["action"] == "APPROVE"].iloc[0]
    assert approve_arc["dst_color"][1] > approve_arc["dst_color"][0]  # Verde > Rosso
