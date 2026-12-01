"""Suite di validazione end-to-end sui dataset di training Brave New World e Deus Ex."""

from __future__ import annotations

import csv
import json
import unicodedata
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from fraud_engine.config import FraudConfig
from fraud_engine.pipeline import FraudDetectionPipeline
from fraud_engine.schemas import FraudDecision, Residence, UserProfile

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"

# ============================================================================
# Forensic Ground-Truth Inventory — Brave New World - train (#9, #11)
# ============================================================================
BNW_CLONED_ATM_IDS: frozenset[str] = frozenset(
    {
        # Pauline Jones (Feltham -> ATM Piossasco)
        "0739221a-e1b9-438f-acf1-617d6da2aa17",
        "cc65ccc5-a1d5-4341-9a1b-5c970da007f7",
        # Tania Weitzel (Pfarrkirchen -> ATM Piossasco)
        "6ab5bf80-6f00-4ec5-9f5c-0a5b9cdd3543",
        "562d6148-faab-45c3-90a8-886760e87b9c",
        # Vitus Fechner (Bremen -> ATM Gautier)
        "4ac357eb-fcff-49f9-89bd-e5b275d024be",
        "6f23cf8b-ac18-4eec-ba5e-922fa1e221cb",
        "0b6d44d2-db69-479c-83ae-aa16000c417b",
        # Silvestro Valentino (Piossasco -> ATM Bremen)
        "c1dcf568-576d-4539-9750-6c43f7c0cc5f",
        "73b7f039-5b1e-4ed4-8ee4-b94accf05765",
        "e9025772-1f5b-4f17-8d59-ef52663f5b25",
    }
)

BNW_CARD_TESTING_IDS: frozenset[str] = frozenset(
    {
        # Gerhild Caspar -> ClickCove Market (1.85€ probe + 934.73€ drain)
        "434142c6-f0de-4918-bb8f-3b850d33f293",
        "e36fba08-7232-4b40-b055-2f89f8bf7fd4",
    }
)

BNW_CORE_FRAUD_IDS: frozenset[str] = BNW_CLONED_ATM_IDS | BNW_CARD_TESTING_IDS

# Post-smishing outlier transfers & cross-category anomalies documented in #9 Section 3.C
BNW_OPTIONAL_ANOMALY_IDS: frozenset[str] = frozenset(
    {
        "c50d72fb-5521-44a6-957e-e9295821f985",
        "5594f057-803f-487e-aa94-312ec123e51c",
        "fd1ae29e-1c0a-481b-96c6-dac5e75b7236",
        "67283712-b9f0-4f31-8271-9e213372849b",
        "d5423285-5b25-4d7c-8140-b286e5ce5e80",
        "2615ed4b-b3cb-41e3-87d8-95921187f5c2",
        "f370ce49-3045-45c4-9dd1-5f9b51f1d095",
        "143216e7-5c30-4c50-abae-67a5a9a793e0",
        "c61ef749-83b4-4a89-90e4-98a95ff0a8b6",
        "93159c2d-35da-4f53-b1e9-fc747b0eb6cb",
        "3b7c35eb-cc78-4815-bad6-2036e0e4eed1",
        "e7c079c5-f256-4914-8e03-a3d558af4dff",
    }
)

BNW_ALIBI_IDS: frozenset[str] = frozenset(
    {
        "115b1df1-5d4d-44d9-b182-446370715a4f",
        "5b59b3fc-7217-4299-8470-82e5532e7606",
        "1742dbab-cfc2-49df-b10e-f8c0deccf566",
        "58b1413f-2cd1-416e-8a81-b1d1237d9d47",
    }
)

# ============================================================================
# Forensic Ground-Truth Inventory — Deus Ex - train (#10, #11)
# ============================================================================
DE_CLONED_ATM_IDS: frozenset[str] = frozenset(
    {
        # James Patterson (Ceres -> ATM Munich)
        "f5e32244-09ad-46f8-bbf0-2834b69bf19a",
        "1bafaf3a-f871-4705-95dc-cda65778f31c",
        "3d5d6369-7a43-48e0-a00f-ade56ead965b",
        # Guido Döhn (Wiesbaden -> ATM Cornebarrieu)
        "48f6f781-ae6e-406e-8b0c-b6977f3e2bcf",
        "fd3bdfef-57f2-4efb-bf0a-c1c749d9023a",
        # Daniel Shepherd (London -> ATM Indianapolis)
        "d82e14e6-e940-463b-80be-a81ca496cacb",
        "edcc7ce4-893c-4187-b004-34971149afd4",
    }
)

DE_CARD_TESTING_IDS: frozenset[str] = frozenset(
    {
        # Maura Visconti -> QuickCart Marketplace (4.87€ + 1515.66€)
        "bf8d2a49-9524-4879-8fa8-c3d2fbf16018",
        "d7c47f01-81ac-4d27-b25e-0b1f4f465a07",
        # Salvatore Ladeck -> BrightLane Commerce (3.19€ + 3368.54€)
        "8ae48991-5258-4454-841e-f665ec697fbb",
        "90223607-0971-4227-8966-54da453026dc",
    }
)

DE_APP_MULE_TRANSFER_IDS: frozenset[str] = frozenset(
    {
        # BRNT -> IT86Y4101281710164412300201212
        "b7427ad2-3cd9-46d2-b35e-95b9dd374947",
        "1e615b13-4e50-4b0d-b0a6-af32945dbd72",
        "c5cbac31-13af-4205-965d-12629c734cc6",
        # VSCN -> IT15A6578198950277682151444429
        "508b6c4d-aa15-457b-858c-caf6d70a57b0",
        "dacf8613-d0d1-47c8-9a03-a39be77c64f5",
        # PRKR -> IT33P9835241233456932089164864
        "a8450d00-25b7-411a-8cd5-df1fb7226a34",
        "2a76d5c1-6690-4ca0-9343-f41ba6ccb873",
        "41e6971e-f4a3-40bd-852c-7ce368fd2ba6",
        # MBRT -> IT68R4426455895165680136404558
        "9b57a1c6-882f-4072-b27e-b848372c1813",
        "4f372069-f04b-4b88-b550-6df3fb575b7b",
        # SPNC -> IT91A1799687963808329261492465
        "4cfd02bf-cd52-4671-b24c-ed7a3fdc52f2",
        "9871fab0-0dc1-4199-a2e9-6223d27e8b45",
        # DÖHN -> IT55F6285872461528574119400043 (shared mule)
        "c2804d8c-9c5d-4aa3-8248-692e4e581389",
        "c6963f1c-5ad0-4d90-8c38-b8364b056653",
        "2bae2d06-4437-416e-9f55-5885ff62fc6b",
        # LDCK -> IT55F6285872461528574119400043 (shared mule)
        "676272b4-c535-4327-8dd6-6d6174d2b25a",
        "0496e5c2-8c1d-439b-b8ca-faa8acef6bbb",
        "a89ffb9e-0351-489f-865f-3b60fef7696f",
        # CHVN -> IT15S8168943784408271604197912
        "2deadd41-54d4-430d-b920-54c126ab19f0",
        "ab56e5ac-9491-4ac7-9ebe-6380f7f6f256",
        "60ae66fb-8845-45ee-9c3a-eae076d9230f",
        # BLND -> IT62W5853290595687745805500102
        "e8b4bf9d-e852-46e3-82f2-25a7b9e7d748",
        "b660dd66-ff1b-41b6-b3ae-8b538e96cc54",
        "ac7ba9aa-3afc-4666-8d03-45e151581e74",
    }
)

DE_FRAUD_IDS: frozenset[str] = DE_CLONED_ATM_IDS | DE_CARD_TESTING_IDS | DE_APP_MULE_TRANSFER_IDS

DE_ALIBI_IDS: frozenset[str] = frozenset(
    {
        "308ac0eb-0e29-4d3b-9442-ac6ad50d685f",
        "a525b62f-468f-48f5-ae1d-bc74264f0e16",
        "d18b5672-97d6-49a0-ad97-011584e64842",
        "dfa4e070-0939-407b-abfe-5acb40ca503a",
        "992bb211-3a18-4873-ad82-06c96bd6c599",
    }
)


@dataclass
class DatasetRunResult:
    data_dir: Path
    pipeline: FraudDetectionPipeline
    n_users: int
    n_pings: int
    raw_rows: list[dict[str, str]]
    decisions: list[FraudDecision]
    by_id: dict[str, FraudDecision]


def locate_training_dataset(relative_candidates: list[str], folder_label: str) -> Path | None:
    """Individua automaticamente la cartella di un dataset di training (ignorando __MACOSX)."""
    for rel in relative_candidates:
        candidate = DATA_DIR / rel
        if (candidate / "transactions.csv").exists() and (candidate / "users.json").exists():
            return candidate

    if DATA_DIR.exists():
        for csv_file in DATA_DIR.rglob("transactions.csv"):
            if "__MACOSX" in csv_file.parts:
                continue
            parent = csv_file.parent
            if parent.name == folder_label and (parent / "users.json").exists():
                return parent
    return None


def _execute_dataset(ds_dir: Path, tmp_db: Path) -> DatasetRunResult:
    cfg = FraudConfig(data_dir=ds_dir, db_path=tmp_db)
    pipeline = FraudDetectionPipeline(config=cfg)
    n_users, n_pings = pipeline.load_reference_data()

    with open(ds_dir / "transactions.csv", "r", encoding="utf-8") as handle:
        raw_rows = list(csv.DictReader(handle))

    decisions = pipeline.run_csv()
    by_id = {d.transaction_id: d for d in decisions}
    return DatasetRunResult(
        data_dir=ds_dir,
        pipeline=pipeline,
        n_users=n_users,
        n_pings=n_pings,
        raw_rows=raw_rows,
        decisions=decisions,
        by_id=by_id,
    )


@pytest.fixture(scope="module")
def bnw_run(tmp_path_factory: pytest.TempPathFactory) -> DatasetRunResult:
    ds_dir = locate_training_dataset(
        [
            "Brave+New+World+-+train/Brave New World - train",
            "Brave New World - train",
        ],
        "Brave New World - train",
    )
    if ds_dir is None:
        pytest.skip("Dataset 'Brave New World - train' non presente in data/")
    tmp_db = tmp_path_factory.mktemp("bnw_state") / "fraud_state.db"
    return _execute_dataset(ds_dir, tmp_db)


@pytest.fixture(scope="module")
def deusex_run(tmp_path_factory: pytest.TempPathFactory) -> DatasetRunResult:
    ds_dir = locate_training_dataset(
        [
            "Deus+Ex+-+train/Deus Ex - train",
            "Deus Ex - train",
        ],
        "Deus Ex - train",
    )
    if ds_dir is None:
        pytest.skip("Dataset 'Deus Ex - train' non presente in data/")
    tmp_db = tmp_path_factory.mktemp("deusex_state") / "fraud_state.db"
    return _execute_dataset(ds_dir, tmp_db)


def _nfc(text: str) -> str:
    return unicodedata.normalize("NFC", text).strip()


def _lookup_biotag_key(biotag_map: dict[str, str], biotag: str) -> str | None:
    for candidate in (biotag, _nfc(biotag), unicodedata.normalize("NFD", biotag)):
        if candidate in biotag_map:
            return biotag_map[candidate]
    return None


def _assert_biotag_multi_iban_and_cities(
    run: DatasetRunResult,
    expected_users: int,
    expected_physical_cities: int,
) -> None:
    assert run.n_users == expected_users, (
        f"Attesi {expected_users} utenti caricati, trovati {run.n_users}"
    )

    pings_raw: list[dict[str, Any]] = json.loads(
        (run.data_dir / "locations.json").read_text(encoding="utf-8")
    )
    distinct_biotags = {_nfc(p["biotag"]) for p in pings_raw if p.get("biotag")}
    assert len(distinct_biotags) == expected_users

    # 1. 100% Biotag -> UserProfile linking
    mapped_user_keys: set[str] = set()
    for bt in distinct_biotags:
        user_key = _lookup_biotag_key(run.pipeline.biotag_to_user_key, bt)
        assert user_key is not None, f"Biotag non collegato in biotag_to_user_key: {bt}"
        assert user_key in run.pipeline.users_by_key, (
            f"Chiave utente {user_key} assente da users_by_key per biotag {bt}"
        )
        profile = run.pipeline.users_by_key[user_key]
        assert profile.last_name != "", f"Biotag {bt} collegato a un DYNAMIC_USER fittizio"
        mapped_user_keys.add(profile.iban or profile.user_id)

    assert len(mapped_user_keys) == expected_users, (
        f"Collisione nel linking biotag: {len(mapped_user_keys)}/{expected_users} utenti distinti"
    )

    # 2. Multi-IBAN linking: ogni IBAN secondario usato da un biotag registrato deve puntare allo stesso UserProfile
    secondary_iban_checked = 0
    for row in run.raw_rows:
        sender_bt = _nfc(row.get("sender_id", ""))
        sender_iban = row.get("sender_iban", "").strip()
        if not sender_bt or sender_bt.upper().startswith("EMP") or not sender_iban:
            continue
        if sender_bt in distinct_biotags:
            canonical_key = _lookup_biotag_key(run.pipeline.biotag_to_user_key, sender_bt)
            assert canonical_key is not None
            expected_profile = run.pipeline.users_by_key[canonical_key]
            assert sender_iban in run.pipeline.users_by_key, (
                f"IBAN secondario {sender_iban} per {sender_bt} non registrato in users_by_key"
            )
            bound_profile = run.pipeline.users_by_key[sender_iban]
            assert (bound_profile.iban or bound_profile.user_id) == (
                expected_profile.iban or expected_profile.user_id
            ), f"IBAN {sender_iban} associato a profilo errato per {sender_bt}"
            secondary_iban_checked += 1

    assert secondary_iban_checked > 0

    # 3. 100% copertura coordinate dinamiche delle città fisiche
    physical_types = {"in-person payment", "withdrawal"}
    physical_cities: set[str] = set()
    city_coords_map = getattr(run.pipeline.spatial, "city_coords", {})
    normalized_coords_keys = {_nfc(k).lower() for k in city_coords_map}

    for row in run.raw_rows:
        tx_type = row.get("transaction_type", "").strip().lower()
        loc = row.get("location", "").strip()
        if tx_type in physical_types and loc:
            city_name = _nfc(loc.split(" - ")[0].strip())
            physical_cities.add(city_name)
            decision = run.by_id[row["transaction_id"]]
            assert abs(decision.latitude) > 1e-6 or abs(decision.longitude) > 1e-6, (
                f"Coordinate (0, 0) non risolte per transazione fisica {row['transaction_id']} a {city_name}"
            )
            if normalized_coords_keys:
                assert city_name.lower() in normalized_coords_keys, (
                    f"Città fisica '{city_name}' mancante da spatial.city_coords"
                )

    assert len(physical_cities) == expected_physical_cities, (
        f"Attese {expected_physical_cities} città fisiche, trovate {len(physical_cities)}"
    )


def test_bnw_biotag_multi_iban_and_city_coords(bnw_run: DatasetRunResult) -> None:
    """Verifica linking 7/7 biotag, multi-IBAN e 14/14 città fisiche in Brave New World."""
    _assert_biotag_multi_iban_and_cities(
        bnw_run,
        expected_users=7,
        expected_physical_cities=14,
    )


def test_deusex_biotag_multi_iban_and_city_coords(deusex_run: DatasetRunResult) -> None:
    """Verifica linking 12/12 biotag (inclusi accenti NFC/NFD), multi-IBAN e 37/37 città in Deus Ex."""
    _assert_biotag_multi_iban_and_cities(
        deusex_run,
        expected_users=12,
        expected_physical_cities=37,
    )


def test_bnw_zero_payroll_false_positives(bnw_run: DatasetRunResult) -> None:
    """Verifica 0 falsi positivi sugli 84 accrediti stipendio EMP* / Salary payment in BNW."""
    salary_ids = [
        r["transaction_id"]
        for r in bnw_run.raw_rows
        if r.get("sender_id", "").upper().startswith("EMP")
        or "salary payment" in r.get("description", "").lower()
    ]
    assert len(salary_ids) == 84
    flagged_salaries = [
        tid for tid in salary_ids if bnw_run.by_id[tid].action != "APPROVE"
    ]
    assert flagged_salaries == [], (
        f"Falsi positivi su accrediti stipendio BNW ({len(flagged_salaries)}/84): {flagged_salaries}"
    )


def test_deusex_zero_payroll_false_positives(deusex_run: DatasetRunResult) -> None:
    """Verifica 0 falsi positivi sui 144 accrediti stipendio EMP* / Salary payment in Deus Ex."""
    salary_ids = [
        r["transaction_id"]
        for r in deusex_run.raw_rows
        if r.get("sender_id", "").upper().startswith("EMP")
        or "salary payment" in r.get("description", "").lower()
    ]
    assert len(salary_ids) == 144
    flagged_salaries = [
        tid for tid in salary_ids if deusex_run.by_id[tid].action != "APPROVE"
    ]
    assert flagged_salaries == [], (
        f"Falsi positivi su accrediti stipendio DE ({len(flagged_salaries)}/144): {flagged_salaries}"
    )


def test_bnw_zero_home_city_alibi_poisoning(bnw_run: DatasetRunResult) -> None:
    """Verifica che i 4 acquisti alibi nella città di residenza non subiscano Impossible Travel poisoning."""
    for tid in BNW_ALIBI_IDS:
        assert tid in bnw_run.by_id, f"Transazione alibi BNW mancante: {tid}"
        dec = bnw_run.by_id[tid]
        assert dec.impossible_travel is False, (
            f"Falso Impossible Travel sull'acquisto alibi casalingo {tid} ({dec.city}, speed={dec.speed_kmh})"
        )
        assert dec.action == "APPROVE", (
            f"Acquisto alibi casalingo {tid} erroneamente segnalato come {dec.action}: {dec.reasons}"
        )


def test_deusex_zero_home_city_alibi_poisoning(deusex_run: DatasetRunResult) -> None:
    """Verifica che i 5 acquisti alibi nella città di residenza in Deus Ex siano tutti APPROVE."""
    for tid in DE_ALIBI_IDS:
        assert tid in deusex_run.by_id, f"Transazione alibi DE mancante: {tid}"
        dec = deusex_run.by_id[tid]
        assert dec.impossible_travel is False, (
            f"Falso Impossible Travel sull'acquisto alibi casalingo {tid} ({dec.city}, speed={dec.speed_kmh})"
        )
        assert dec.action == "APPROVE", (
            f"Acquisto alibi casalingo {tid} erroneamente segnalato come {dec.action}: {dec.reasons}"
        )


def test_bnw_recognition_metrics(bnw_run: DatasetRunResult) -> None:
    """Valuta Recall >= 0.90 sulle 12 frodi core di BNW e False Positive Rate < 2%."""
    flagged_ids = {
        d.transaction_id
        for d in bnw_run.decisions
        if d.action in ("MFA_REQUIRED", "BLOCK")
    }

    tp_core = len(BNW_CORE_FRAUD_IDS & flagged_ids)
    fn_core = len(BNW_CORE_FRAUD_IDS - flagged_ids)
    core_recall = tp_core / len(BNW_CORE_FRAUD_IDS)

    all_ids = {d.transaction_id for d in bnw_run.decisions}
    clean_benign_ids = all_ids - BNW_CORE_FRAUD_IDS - BNW_OPTIONAL_ANOMALY_IDS
    fp_clean = len(clean_benign_ids & flagged_ids)
    fpr = fp_clean / len(clean_benign_ids)

    missed_core = sorted(BNW_CORE_FRAUD_IDS - flagged_ids)
    fp_samples = sorted(clean_benign_ids & flagged_ids)[:10]

    assert core_recall >= 0.90, (
        f"Recall core BNW insufficiente: {core_recall:.3f} ({tp_core}/12, fn={fn_core}, missed={missed_core})"
    )
    assert fpr < 0.02, (
        f"False Positive Rate BNW troppo elevato: {fpr:.4f} ({fp_clean}/{len(clean_benign_ids)}, esempi={fp_samples})"
    )


def test_deusex_recognition_metrics(deusex_run: DatasetRunResult) -> None:
    """Valuta Recall >= 0.90, Precision >= 0.85 e F1 >= 0.88 sulle 35 frodi di Deus Ex."""
    assert len(DE_FRAUD_IDS) == 35

    flagged_ids = {
        d.transaction_id
        for d in deusex_run.decisions
        if d.action in ("MFA_REQUIRED", "BLOCK")
    }

    tp = len(DE_FRAUD_IDS & flagged_ids)
    fp = len(flagged_ids - DE_FRAUD_IDS)
    fn = len(DE_FRAUD_IDS - flagged_ids)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    missed = sorted(DE_FRAUD_IDS - flagged_ids)
    false_positives = sorted(flagged_ids - DE_FRAUD_IDS)[:10]

    assert recall >= 0.90, (
        f"Recall Deus Ex insufficiente: {recall:.3f} ({tp}/35, missed={missed})"
    )
    assert precision >= 0.85, (
        f"Precision Deus Ex insufficiente: {precision:.3f} (tp={tp}, fp={fp}, fp_samples={false_positives})"
    )
    assert f1 >= 0.88, (
        f"F1 Deus Ex insufficiente: {f1:.3f} (P={precision:.3f}, R={recall:.3f})"
    )


def test_comms_threat_intel_causal_verification(
    bnw_run: DatasetRunResult,
    deusex_run: DatasetRunResult,
    tmp_path: Path,
) -> None:
    """Verifica la causalità rigorosa di CommsThreatIntelEngine e zero falsi blocchi su transazioni benigne."""
    from fraud_engine.comms import CommsThreatIntelEngine

    # 1. Cartella priva di comunicazioni -> ritorno pulito 0
    empty_engine = CommsThreatIntelEngine(window_hours=72.0)
    assert empty_engine.load_from_dir(tmp_path, [], {}) == 0

    # 2. Test sintetico di causalità stretta + direct_entity_match su IBAN compromesso
    synth_user = UserProfile(
        user_id="USR-TEST",
        first_name="Marco",
        last_name="Bianchi",
        birth_year=1985,
        iban="IT60X0542811101000000123456",
        residence=Residence(city="Milano", lat=45.4642, lng=9.1900),
    )
    synth_mail = (
        'From: "PayPal Security" <security@paypa1-secure.net>\n'
        'To: "Marco Bianchi" <marco.bianchi@example.com>\n'
        "Subject: Urgent account locked: verify immediately to avoid suspension\n"
        "Date: Wed, 15 May 2087 10:00:00 +0000\n\n"
        "Please wire verification settlement to IT99Q1234567890123456789012 or visit "
        "https://paypa1-secure.net/verify immediately."
    )
    (tmp_path / "mails.json").write_text(
        json.dumps([{"mail": synth_mail}]),
        encoding="utf-8",
    )

    synth_engine = CommsThreatIntelEngine(window_hours=72.0)
    loaded_synth = synth_engine.load_from_dir(tmp_path, [synth_user], {})
    assert loaded_synth >= 1

    # Prima della mail (zero future leakage)
    before_exp = synth_engine.evaluate_exposure(
        user_key=synth_user.iban,
        timestamp=datetime(2087, 5, 15, 9, 30, 0),
        recipient_iban="IT99Q1234567890123456789012",
    )
    assert before_exp.has_recent_lure is False
    assert before_exp.direct_entity_match is False

    # 2 ore dopo la mail -> esposizione attiva + match diretto sull'IBAN malevolo
    after_exp = synth_engine.evaluate_exposure(
        user_key=synth_user.iban,
        timestamp=datetime(2087, 5, 15, 12, 0, 0),
        recipient_iban="IT99Q1234567890123456789012",
    )
    assert after_exp.has_recent_lure is True
    assert after_exp.lure_score > 0.0
    assert "mail" in after_exp.channels
    assert after_exp.direct_entity_match is True

    # Oltre la finestra di 72h -> esposizione scaduta
    expired_exp = synth_engine.evaluate_exposure(
        user_key=synth_user.iban,
        timestamp=datetime(2087, 5, 19, 12, 0, 0),
        recipient_iban="IT99Q1234567890123456789012",
    )
    assert expired_exp.has_recent_lure is False

    # 3. Verifica su Brave New World & Deus Ex reali (zero look-ahead a fine 2086 + rilevazione multicanale)
    unique_bnw_users = {id(u): u for u in bnw_run.pipeline.users_by_key.values()}.values()
    bnw_comms = CommsThreatIntelEngine(window_hours=72.0)
    bnw_threats = bnw_comms.load_from_dir(
        bnw_run.data_dir,
        unique_bnw_users,
        bnw_run.pipeline.biotag_to_user_key,
    )
    assert bnw_threats > 0

    for u in unique_bnw_users:
        ukey = u.iban or u.user_id
        pre_2087 = bnw_comms.evaluate_exposure(ukey, datetime(2086, 12, 31, 12, 0, 0))
        assert pre_2087.has_recent_lure is False, (
            f"Leakage dal futuro rilevato in BNW per {ukey} al 2086-12-31"
        )

    vlnt_key = _lookup_biotag_key(bnw_run.pipeline.biotag_to_user_key, "VLNT-SLVS-7DC-PIO-0")
    assert vlnt_key is not None
    # Mail phishing BNW-M05 a Silvestro Valentino: Tue, 21 Jan 2087 21:46:07 +0100 (20:46:07 UTC)
    vlnt_exp = bnw_comms.evaluate_exposure(vlnt_key, datetime(2087, 1, 22, 10, 0, 0))
    assert vlnt_exp.has_recent_lure is True
    assert "mail" in vlnt_exp.channels

    unique_de_users = {id(u): u for u in deusex_run.pipeline.users_by_key.values()}.values()
    de_comms = CommsThreatIntelEngine(window_hours=72.0)
    de_threats = de_comms.load_from_dir(
        deusex_run.data_dir,
        unique_de_users,
        deusex_run.pipeline.biotag_to_user_key,
    )
    assert de_threats > 0

    for u in unique_de_users:
        ukey = u.iban or u.user_id
        pre_2087 = de_comms.evaluate_exposure(ukey, datetime(2086, 12, 31, 12, 0, 0))
        assert pre_2087.has_recent_lure is False, (
            f"Leakage dal futuro rilevato in DE per {ukey} al 2086-12-31"
        )

    # Vishing audio su Salvatore Ladeck (20870317_132144-salvatore_ladeck.mp3 -> +5.7h card-test)
    ldck_key = _lookup_biotag_key(deusex_run.pipeline.biotag_to_user_key, "LDCK-SLVT-7F8-MUN-0")
    assert ldck_key is not None
    ldck_exp = de_comms.evaluate_exposure(ldck_key, datetime(2087, 3, 17, 19, 0, 44))
    assert ldck_exp.has_recent_lure is True
    assert "audio" in ldck_exp.channels

    # Smishing Coinbase Security su Maura Visconti prima del bonifico APP 508b6c4d (2087-01-11T15:25:32)
    vscn_key = _lookup_biotag_key(deusex_run.pipeline.biotag_to_user_key, "VSCN-MRAU-807-BRI-1")
    assert vscn_key is not None
    vscn_exp = de_comms.evaluate_exposure(vscn_key, datetime(2087, 1, 11, 15, 25, 32))
    assert vscn_exp.has_recent_lure is True
    assert "sms" in vscn_exp.channels

    # 4. Transazioni benigne di routine entro 72h da mail di phishing ignorate devono restare APPROVE
    benign_post_lure_ids = [
        "7ee5f86b-bc25-4d5b-adaa-47854a04441b",  # BLND addebito diretto 17.6h dopo BEC mail DE-M06
        "ea56ae1f-fd5b-44bb-aab5-3f67afd7ea2b",  # BLND bonifico legittimo 25.2h dopo BEC mail DE-M06
        "ffde7596-f0ff-48a0-9027-b5719769451f",  # BLND e-commerce routine 46.9h dopo BEC mail DE-M06
        "81983285-f2b1-4ae1-9bbf-069fb7f0b53b",  # DÖHN affitto mensile 22.0h dopo prize scam mail DE-M02
    ]
    for tid in benign_post_lure_ids:
        dec = deusex_run.by_id[tid]
        assert dec.action == "APPROVE", (
            f"Transazione benigna di routine {tid} falsamente penalizzata dopo phishing: "
            f"{dec.action} ({dec.reasons})"
        )
