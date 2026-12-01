#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generatore deterministico e coerente di users.json, locations.json e transactions.csv."""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

CITIES: dict[str, tuple[float, float]] = {
    "Milano": (45.4642, 9.1900),
    "Roma": (41.9028, 12.4964),
    "Torino": (45.0703, 7.6869),
    "Napoli": (40.8518, 14.2681),
    "Berlin": (52.5200, 13.4050),
    "Audincourt": (47.4836, 6.8403),
    "Hampstead": (51.5541, -0.1744),
    "Paris": (48.8566, 2.3522),
}

SEED_USERS = [
    ("Alain", "Regnier", 1986, 34100, "Office Clerk", "FR76300060050000008066026", "RGNR-ALAI-001", "Audincourt", 0.52),
    ("Karl-Hermann", "Girschner", 1995, 33200, "Junior Developer", "DE89370400440532013456", "GRSC-KARL-002", "Berlin", 0.45),
    ("Tracy", "Birch", 1989, 22700, "Ride-share Driver", "GB82WEST12345698765432", "BRCH-TRCY-003", "Hampstead", 0.58),
    ("Marco", "Rossi", 1988, 42000, "Full Stack Developer", "IT87X9744454583635094041887", "RSSM-MRCO-004", "Milano", 0.35),
    ("Giulia", "Bianchi", 1992, 38500, "Backend Developer", "IT24Q9761542929117361438734", "BNCG-GIUL-005", "Milano", 0.30),
    ("Elena", "Romano", 1990, 41000, "SRE Engineer", "IT60X0542811101000000009911", "RMNE-ELEN-006", "Roma", 0.28),
    ("Luca", "Ferrari", 1985, 48000, "Tech Lead", "IT19K6545578802800372895511", "FRRL-LUCA-007", "Torino", 0.32),
    ("Sofia", "Rizzo", 1994, 31500, "Product Analyst", "IT42A0306909606100000123456", "RZZS-SOFI-008", "Napoli", 0.48),
    ("Andrea", "Bruno", 1991, 36000, "Data Engineer", "IT77B0503401600000000234567", "BRNA-ANDR-009", "Roma", 0.34),
    ("Valentina", "Conti", 1993, 35500, "UX Designer", "IT53C0200801600000000345678", "CNTV-VALE-010", "Milano", 0.41),
    ("Francesco", "Galli", 1984, 52000, "Cloud Architect", "IT88D0103001600000000456789", "GLLF-FRAN-011", "Torino", 0.25),
    ("Laura", "Poli", 1996, 29000, "QA Engineer", "IT11E0306901600000000567890", "PLIL-LAUR-012", "Napoli", 0.44),
    ("Simone", "Dei", 1987, 39500, "Security Analyst", "IT22F0503401600000000678901", "DEIS-SIMO-013", "Milano", 0.22),
    ("Anna", "Greco", 1990, 34000, "API Developer", "IT33G0200801600000000789012", "GRCA-ANNA-014", "Roma", 0.37),
    ("Paolo", "Ricci", 1983, 55000, "Engineering Manager", "IT44H0103001600000000890123", "RCCP-PAOL-015", "Torino", 0.29),
    ("Clara", "Vidal", 1991, 36200, "Database Admin", "FR8530004005000000901234516", "VDLC-CLAR-016", "Audincourt", 0.33),
    ("Thomas", "Laurent", 1986, 49800, "AI Researcher", "FR1420041010050500013M02606", "LRNT-THOM-017", "Paris", 0.31),
    ("Sophie", "Martin", 1993, 37800, "Frontend Developer", "FR7611315000011234567890138", "MRTS-SOPH-018", "Paris", 0.40),
    ("Hannah", "Mueller", 1989, 44200, "Product Owner", "DE41500105175407324931", "MLLH-HANN-019", "Berlin", 0.36),
    ("Martin", "Schmidt", 1985, 58500, "Principal Architect", "DE91100000000123456789", "SCHM-MART-020", "Berlin", 0.26),
    ("Alicia", "Mason", 1987, 46000, "Senior Developer", "GB29NWBK60161331926819", "MSNA-ALIC-021", "Hampstead", 0.30),
    ("Oliver", "Hartmann", 1982, 65000, "CTO", "DE75512108001245126199", "HRTO-OLIV-022", "Berlin", 0.20),
    ("Natalia", "Santos", 1994, 36900, "Platform Engineer", "FR4910096000301234567890125", "SNTN-NATA-023", "Paris", 0.39),
    ("Lorenzo", "Moretti", 1992, 37300, "Network Engineer", "IT66L0306901600000000901234", "MRTL-LORE-024", "Milano", 0.35),
    ("Giancarlo", "Palmieri", 1988, 43500, "ML Engineer", "IT99M0503401600000000112233", "PLMG-GIAN-025", "Roma", 0.27),
]

MERCHANTS = [
    ("Esselunga Milano", "IT00MERCH0000000000000001"),
    ("Amazon EU", "LU00MERCH0000000000000002"),
    ("Trenitalia", "IT00MERCH0000000000000003"),
    ("Enel Energia", "IT00MERCH0000000000000004"),
    ("Carrefour City", "FR00MERCH0000000000000005"),
    ("Deutsche Bahn", "DE00MERCH0000000000000006"),
    ("TfL London", "GB00MERCH0000000000000007"),
    ("Farmacia Centrale", "IT00MERCH0000000000000008"),
]


def build_users() -> list[dict]:
    users = []
    for idx, (fn, ln, byear, sal, job, iban, biotag, city, vuln) in enumerate(SEED_USERS, start=1):
        lat, lng = CITIES[city]
        users.append(
            {
                "user_id": f"USR-{idx:03d}",
                "first_name": fn,
                "last_name": ln,
                "birth_year": byear,
                "salary": sal,
                "job": job,
                "iban": iban,
                "biotag": biotag,
                "vulnerability_score": vuln,
                "residence": {
                    "city": city,
                    "lat": lat,
                    "lng": lng,
                },
                "description": (
                    f"{fn} {ln} lavora come {job} a {city} con reddito annuo {sal} EUR."
                ),
            }
        )
    return users


def build_locations(users: list[dict], rng: random.Random) -> list[dict]:
    """Genera 20 ping GPS storici coerenti (2026-05-01 -> 2026-05-14) per ciascun utente."""
    pings: list[dict] = []
    base = datetime(2026, 5, 1, 8, 0, 0)
    for u in users:
        res = u["residence"]
        for day_offset in range(14):
            for _ in range(2):
                ts = base + timedelta(
                    days=day_offset,
                    hours=rng.randint(0, 13),
                    minutes=rng.randint(0, 59),
                )
                pings.append(
                    {
                        "biotag": u["biotag"],
                        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "lat": round(res["lat"] + rng.uniform(-0.02, 0.02), 4),
                        "lng": round(res["lng"] + rng.uniform(-0.02, 0.02), 4),
                        "city": res["city"],
                    }
                )
    pings.sort(key=lambda p: p["timestamp"])
    return pings


def build_transactions(users: list[dict], rng: random.Random) -> list[dict]:
    """Genera ~240 transazioni cronologiche nel 2026-05-15 con 5 archetipi di frode."""
    txs: list[dict] = []
    day_start = datetime(2026, 5, 15, 8, 0, 0)

    # 1. 205 transazioni legittime distribuite tra 08:00 e 23:00
    for i in range(205):
        u = rng.choice(users)
        res = u["residence"]
        merchant_name, merchant_iban = rng.choice(MERCHANTS)
        ts = day_start + timedelta(minutes=i * 4 + rng.randint(0, 3))
        txs.append(
            {
                "transaction_id": f"tx-{i + 1:04d}",
                "sender": f"{u['first_name']} {u['last_name']}",
                "recipient": merchant_name,
                "sender_iban": u["iban"],
                "recipient_iban": merchant_iban,
                "amount": round(rng.uniform(12.0, 390.0), 2),
                "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "lat": round(res["lat"] + rng.uniform(-0.015, 0.015), 4),
                "lng": round(res["lng"] + rng.uniform(-0.015, 0.015), 4),
                "city": res["city"],
                "transaction_type": "e-commerce" if i % 3 == 0 else "in-person",
                "is_fraud": "False",
                "fraud_scenario": "LEGITIMATE",
            }
        )

    user_by_name = {f"{u['first_name']} {u['last_name']}": u for u in users}

    # 2. Scenario EXTREME_AMOUNT (4 frodi ad importo estremo)
    extreme_targets = [
        ("fra-ext-01", "Sofia Rizzo", 15500.00, datetime(2026, 5, 15, 10, 12, 0), "Napoli", 40.8518, 14.2681),
        ("fra-ext-02", "Giulia Bianchi", 11250.00, datetime(2026, 5, 15, 13, 42, 0), "Milano", 45.4642, 9.1900),
        ("fra-ext-03", "Elena Romano", 7890.00, datetime(2026, 5, 15, 17, 18, 0), "Roma", 41.9028, 12.4964),
        ("fra-ext-04", "Andrea Bruno", 9450.00, datetime(2026, 5, 15, 23, 25, 0), "Zurich", 47.3769, 8.5417),
    ]
    for tx_id, uname, amt, ts, city, lat, lng in extreme_targets:
        u = user_by_name[uname]
        txs.append(
            {
                "transaction_id": tx_id,
                "sender": uname,
                "recipient": "Offshore Luxury Goods",
                "sender_iban": u["iban"],
                "recipient_iban": "CH9300762011623852957",
                "amount": amt,
                "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "lat": lat,
                "lng": lng,
                "city": city,
                "transaction_type": "transfer",
                "is_fraud": "True",
                "fraud_scenario": "EXTREME_AMOUNT",
            }
        )

    # 3. Scenario IMPOSSIBLE_TRAVEL (Marco Rossi: Milano 11:00 -> New York 11:15 -> Tokyo 11:30)
    marco = user_by_name["Marco Rossi"]
    txs.append(
        {
            "transaction_id": "leg-mr-01",
            "sender": "Marco Rossi",
            "recipient": "Esselunga Milano",
            "sender_iban": marco["iban"],
            "recipient_iban": "IT00MERCH0000000000000001",
            "amount": 64.50,
            "timestamp": "2026-05-15T11:00:00Z",
            "lat": 45.4642,
            "lng": 9.1900,
            "city": "Milano",
            "transaction_type": "in-person",
            "is_fraud": "False",
            "fraud_scenario": "LEGITIMATE",
        }
    )
    txs.append(
        {
            "transaction_id": "fra-it-01",
            "sender": "Marco Rossi",
            "recipient": "NYC Electronics",
            "sender_iban": marco["iban"],
            "recipient_iban": "US99BANK000011112222",
            "amount": 1450.00,
            "timestamp": "2026-05-15T11:15:00Z",
            "lat": 40.7128,
            "lng": -74.0060,
            "city": "New York",
            "transaction_type": "in-person",
            "is_fraud": "True",
            "fraud_scenario": "IMPOSSIBLE_TRAVEL",
        }
    )
    txs.append(
        {
            "transaction_id": "fra-it-02",
            "sender": "Marco Rossi",
            "recipient": "Tokyo Watch Store",
            "sender_iban": marco["iban"],
            "recipient_iban": "JP88BANK000033334444",
            "amount": 2100.00,
            "timestamp": "2026-05-15T11:30:00Z",
            "lat": 35.6762,
            "lng": 139.6503,
            "city": "Tokyo",
            "transaction_type": "in-person",
            "is_fraud": "True",
            "fraud_scenario": "IMPOSSIBLE_TRAVEL",
        }
    )

    # 4. Scenario AML_RING (Alain -> Karl-Hermann -> Tracy -> Alain)
    alain = user_by_name["Alain Regnier"]
    karl = user_by_name["Karl-Hermann Girschner"]
    tracy = user_by_name["Tracy Birch"]
    aml_ring = [
        ("bf901d50", alain, karl, 4000.00, "2026-05-15T14:10:00Z", "Zurich", 47.3769, 8.5417),
        ("d346ced9", karl, tracy, 3950.00, "2026-05-15T14:15:00Z", "Zurich", 47.3769, 8.5417),
        ("cc4a1428", tracy, alain, 3900.00, "2026-05-15T14:20:00Z", "Zurich", 47.3769, 8.5417),
    ]
    for tx_id, src, dst, amt, ts_str, city, lat, lng in aml_ring:
        txs.append(
            {
                "transaction_id": tx_id,
                "sender": f"{src['first_name']} {src['last_name']}",
                "recipient": f"{dst['first_name']} {dst['last_name']}",
                "sender_iban": src["iban"],
                "recipient_iban": dst["iban"],
                "amount": amt,
                "timestamp": ts_str,
                "lat": lat,
                "lng": lng,
                "city": city,
                "transaction_type": "transfer",
                "is_fraud": "True",
                "fraud_scenario": "AML_RING",
            }
        )

    # 5. Scenario FAN_OUT (Smurfing: Francesco Galli invia 9 bonifici da 490 EUR in 18 minuti)
    francesco = user_by_name["Francesco Galli"]
    fan_out_base = datetime(2026, 5, 15, 16, 0, 0)
    for k in range(9):
        ts = fan_out_base + timedelta(minutes=k * 2)
        txs.append(
            {
                "transaction_id": f"fra-fout-{k + 1:02d}",
                "sender": "Francesco Galli",
                "recipient": f"Shell Recipient {k + 1}",
                "sender_iban": francesco["iban"],
                "recipient_iban": f"IT00SHELL000000000000{k + 1:04d}",
                "amount": 490.00,
                "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "lat": francesco["residence"]["lat"],
                "lng": francesco["residence"]["lng"],
                "city": francesco["residence"]["city"],
                "transaction_type": "transfer",
                # Le prime transazioni preparatorie scattano dalla 8a quando la finestra Fan-Out si satura
                "is_fraud": "True" if k >= 7 else "False",
                "fraud_scenario": "FAN_OUT" if k >= 7 else "FAN_OUT_PREP",
            }
        )

    # 6. Scenario FAN_IN (Mule Collector: 9 utenti versano a MULE-COLLECTOR-99 in 18 minuti)
    fan_in_base = datetime(2026, 5, 15, 19, 0, 0)
    mule_senders = users[10:19]
    for k, src in enumerate(mule_senders):
        ts = fan_in_base + timedelta(minutes=k * 2)
        txs.append(
            {
                "transaction_id": f"fra-fin-{k + 1:02d}",
                "sender": f"{src['first_name']} {src['last_name']}",
                "recipient": "Mule Collector Account",
                "sender_iban": src["iban"],
                "recipient_iban": "MT84MALT011000012345MTLCAST001S",
                "amount": 850.00,
                "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "lat": src["residence"]["lat"],
                "lng": src["residence"]["lng"],
                "city": src["residence"]["city"],
                "transaction_type": "transfer",
                "is_fraud": "True" if k >= 7 else "False",
                "fraud_scenario": "FAN_IN" if k >= 7 else "FAN_IN_PREP",
            }
        )

    txs.sort(key=lambda r: r["timestamp"])
    return txs


def generate_all(data_dir: Path, seed: int = 42) -> tuple[int, int, int]:
    rng = random.Random(seed)
    data_dir.mkdir(parents=True, exist_ok=True)

    users = build_users()
    locations = build_locations(users, rng)
    transactions = build_transactions(users, rng)

    (data_dir / "users.json").write_text(
        json.dumps(users, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (data_dir / "locations.json").write_text(
        json.dumps(locations, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    fieldnames = [
        "transaction_id",
        "sender",
        "recipient",
        "sender_iban",
        "recipient_iban",
        "amount",
        "timestamp",
        "lat",
        "lng",
        "city",
        "transaction_type",
        "is_fraud",
        "fraud_scenario",
    ]
    with open(data_dir / "transactions.csv", "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(transactions)

    return len(users), len(locations), len(transactions)


def main() -> None:
    parser = argparse.ArgumentParser(description="Genera dataset sintetico coerente per il motore antifrode.")
    parser.add_argument("--data-dir", type=Path, default=Path("data"), help="Directory di output")
    parser.add_argument("--seed", type=int, default=42, help="Seed deterministico")
    args = parser.parse_args()

    n_users, n_locs, n_txs = generate_all(args.data_dir, seed=args.seed)
    print(f"[OK] Dataset generato in '{args.data_dir}':")
    print(f"     - users.json:        {n_users} utenti")
    print(f"     - locations.json:    {n_locs} ping GPS storici")
    print(f"     - transactions.csv:  {n_txs} transazioni cronologiche")


if __name__ == "__main__":
    main()
