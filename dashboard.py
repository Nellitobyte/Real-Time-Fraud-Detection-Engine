#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dashboard Real-Time v2.1 — 5 Pilastri, PyDeck 3D, SHAP Inspector, AML Graph e Multi-Dataset."""

from __future__ import annotations

import csv
import json
import math
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import networkx as nx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import pydeck as pdk
import streamlit as st

ROOT_DIR = Path(__file__).resolve().parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from fraud_engine.config import FraudConfig, discover_datasets  # noqa: E402
from fraud_engine.pipeline import FraudDetectionPipeline  # noqa: E402
from fraud_engine.schemas import Residence, UserProfile, normalize_timestamp  # noqa: E402
from fraud_engine.spatial import haversine_distance  # noqa: E402
from fraud_engine.storage import FraudStateStore  # noqa: E402

st.set_page_config(
    page_title="Real-Time Fraud Detection Engine v2.1",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    .hero-banner {
        background: linear-gradient(120deg, #0f172a 0%, #1e293b 55%, #312e81 100%);
        color: #f8fafc;
        padding: 1.25rem 1.5rem;
        border-radius: 12px;
        border: 1px solid rgba(148, 163, 184, 0.25);
        margin-bottom: 1rem;
    }
    .hero-banner h1 {
        margin: 0;
        font-size: 1.65rem;
        font-weight: 700;
    }
    .hero-banner p {
        margin: 0.35rem 0 0 0;
        color: #cbd5e1;
        font-size: 0.95rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource
def get_config_and_store_for_dir(data_dir_str: str) -> tuple[FraudConfig, FraudStateStore]:
    ds_path = Path(data_dir_str)
    cfg = FraudConfig(data_dir=ds_path, db_path=ds_path / "fraud_state.db")
    assert cfg.db_path is not None
    store = FraudStateStore(cfg.db_path)
    return cfg, store


def ensure_pipeline_initialized(
    dataset_label: str,
    cfg: FraudConfig,
    store: FraudStateStore,
    force_reset: bool = False,
) -> None:
    dataset_changed = st.session_state.get("active_dataset") != dataset_label
    if "pipeline" not in st.session_state or dataset_changed or force_reset:
        pipeline = FraudDetectionPipeline(config=cfg)
        pipeline.load_reference_data()
        if force_reset or store.count_decisions() == 0:
            if cfg.transactions_file.exists():
                decisions = pipeline.run_csv(cfg.transactions_file)
                store.reset()
                store.save_decisions_batch(decisions)
                store.save_metrics(pipeline.optimizer.get_metrics())
        st.session_state["pipeline"] = pipeline
        st.session_state["active_dataset"] = dataset_label
        st.session_state["sim_offset_minutes"] = 10


def _resolve_dataset_max_timestamp(cfg: FraudConfig, store: FraudStateStore) -> datetime:
    recent_rows = store.get_recent_decisions(limit=100_000)
    if recent_rows:
        return max(normalize_timestamp(r.get("timestamp")) for r in recent_rows)

    if cfg.transactions_file.exists():
        parsed: list[datetime] = []
        with open(cfg.transactions_file, "r", encoding="utf-8-sig", errors="replace") as handle:
            reader = csv.DictReader(line.replace("\0", "") for line in handle)
            for row in reader:
                raw_ts = (
                    row.get("timestamp")
                    or row.get("Timestamp")
                    or row.get("time")
                    or row.get("Time")
                )
                if raw_ts:
                    parsed.append(normalize_timestamp(raw_ts))
        if parsed:
            return max(parsed)

    return datetime.now(timezone.utc).replace(tzinfo=None)


def _resolve_sim_users(
    pipeline: FraudDetectionPipeline,
) -> tuple[UserProfile, UserProfile, UserProfile]:
    reg_users = list(getattr(pipeline, "_registered_users", []))
    fallbacks = [
        UserProfile(
            user_id="SIM_USER_01",
            first_name="Marco",
            last_name="Rossi",
            iban="IT87X9744454583635094041887",
            salary=42000.0,
            residence=Residence(city="Milano", lat=45.4642, lng=9.1900),
        ),
        UserProfile(
            user_id="SIM_USER_02",
            first_name="Elena",
            last_name="Conti",
            iban="DE89370400440532013456",
            salary=45000.0,
            residence=Residence(city="Frankfurt", lat=50.1109, lng=8.6821),
        ),
        UserProfile(
            user_id="SIM_USER_03",
            first_name="Lucas",
            last_name="Moreau",
            iban="FR76300060050000008066026",
            salary=48000.0,
            residence=Residence(city="Paris", lat=48.8566, lng=2.3522),
        ),
    ]
    if not reg_users:
        for fb in fallbacks:
            pipeline.register_user(fb, is_registered=True)
        return fallbacks[0], fallbacks[1], fallbacks[2]

    u0 = reg_users[0]
    if len(reg_users) >= 3:
        return u0, reg_users[1], reg_users[2]
    if len(reg_users) == 2:
        u1 = reg_users[1]
        used_ibans = {u0.iban, u1.iban}
        u2 = next((fb for fb in fallbacks if fb.iban not in used_ibans), fallbacks[2])
        return u0, u1, u2

    used_ibans = {u0.iban}
    remaining = [fb for fb in fallbacks if fb.iban not in used_ibans]
    return u0, remaining[0], remaining[1]


def _user_identity(user: UserProfile) -> tuple[str, str, str, float, float]:
    name = user.full_name or user.user_id or "SimUser"
    iban = user.iban or user.user_id or f"SIM_{name.upper().replace(' ', '_')}"
    city = user.residence.city or "Milano"
    lat = float(user.residence.lat)
    lng = float(user.residence.lng)
    if abs(lat) < 1e-6 and abs(lng) < 1e-6:
        lat, lng = 45.4642, 9.1900
    return name, iban, city, lat, lng


def _select_remote_destination(home_lat: float, home_lng: float) -> tuple[str, float, float]:
    candidates = [
        ("New York", 40.7128, -74.0060),
        ("Tokyo", 35.6762, 139.6503),
        ("Sydney", -33.8688, 151.2093),
        ("London", 51.5074, -0.1278),
    ]
    for city, lat, lng in candidates:
        if haversine_distance(home_lat, home_lng, lat, lng) > 3000.0:
            return city, lat, lng
    alt_lng = ((home_lng + 360.0) % 360.0) - 180.0
    return "Antipodes Hub", -home_lat, alt_lng


def simulate_attack(scenario: str, cfg: FraudConfig, store: FraudStateStore) -> int:
    pipeline: FraudDetectionPipeline = st.session_state["pipeline"]
    offset = int(st.session_state.get("sim_offset_minutes", 0))
    st.session_state["sim_offset_minutes"] = offset + 20

    max_ts = _resolve_dataset_max_timestamp(cfg, store)
    base_ts = max_ts + timedelta(minutes=max(offset, 5))
    tag = uuid.uuid4().hex[:5]

    u0, u1, u2 = _resolve_sim_users(pipeline)
    u0_name, u0_iban, home_city, home_lat, home_lng = _user_identity(u0)
    u1_name, u1_iban, u1_city, u1_lat, u1_lng = _user_identity(u1)
    u2_name, u2_iban, u2_city, u2_lat, u2_lng = _user_identity(u2)

    events: list[dict] = []

    if scenario.startswith("Impossible Travel"):
        dest_city, dest_lat, dest_lng = _select_remote_destination(home_lat, home_lng)
        events = [
            {
                "transaction_id": f"live-it1-{tag}",
                "sender": u0_name,
                "recipient": f"Merchant {home_city}",
                "sender_iban": u0_iban,
                "recipient_iban": f"MERCH00HOME{tag.upper()}",
                "amount": 48.0,
                "timestamp": base_ts.isoformat(),
                "lat": home_lat,
                "lng": home_lng,
                "city": home_city,
                "transaction_type": "in-person",
                "is_fraud": False,
                "fraud_scenario": "LEGITIMATE",
            },
            {
                "transaction_id": f"live-it2-{tag}",
                "sender": u0_name,
                "recipient": f"{dest_city} Luxury Watch",
                "sender_iban": u0_iban,
                "recipient_iban": f"MERCH00REM{tag.upper()}",
                "amount": 2850.0,
                "timestamp": (base_ts + timedelta(minutes=10)).isoformat(),
                "lat": dest_lat,
                "lng": dest_lng,
                "city": dest_city,
                "transaction_type": "in-person",
                "is_fraud": True,
                "fraud_scenario": "IMPOSSIBLE_TRAVEL",
            },
        ]
    elif scenario.startswith("Money Laundering Ring"):
        events = [
            {
                "transaction_id": f"live-aml1-{tag}",
                "sender": u0_name,
                "recipient": u1_name,
                "sender_iban": u0_iban,
                "recipient_iban": u1_iban,
                "amount": 4200.0,
                "timestamp": base_ts.isoformat(),
                "lat": home_lat,
                "lng": home_lng,
                "city": home_city,
                "transaction_type": "transfer",
                "is_fraud": True,
                "fraud_scenario": "AML_RING",
            },
            {
                "transaction_id": f"live-aml2-{tag}",
                "sender": u1_name,
                "recipient": u2_name,
                "sender_iban": u1_iban,
                "recipient_iban": u2_iban,
                "amount": 4150.0,
                "timestamp": (base_ts + timedelta(minutes=4)).isoformat(),
                "lat": u1_lat,
                "lng": u1_lng,
                "city": u1_city,
                "transaction_type": "transfer",
                "is_fraud": True,
                "fraud_scenario": "AML_RING",
            },
            {
                "transaction_id": f"live-aml3-{tag}",
                "sender": u2_name,
                "recipient": u0_name,
                "sender_iban": u2_iban,
                "recipient_iban": u0_iban,
                "amount": 4100.0,
                "timestamp": (base_ts + timedelta(minutes=8)).isoformat(),
                "lat": u2_lat,
                "lng": u2_lng,
                "city": u2_city,
                "transaction_type": "transfer",
                "is_fraud": True,
                "fraud_scenario": "AML_RING",
            },
        ]
    elif scenario.startswith("Smurfing Fan-Out"):
        for idx in range(8):
            events.append(
                {
                    "transaction_id": f"live-fo-{idx}-{tag}",
                    "sender": u0_name,
                    "recipient": f"Shell Account {idx}",
                    "sender_iban": u0_iban,
                    "recipient_iban": f"IT00SHELLLIVE{tag.upper()}{idx:02d}",
                    "amount": 495.0,
                    "timestamp": (base_ts + timedelta(minutes=idx)).isoformat(),
                    "lat": home_lat,
                    "lng": home_lng,
                    "city": home_city,
                    "transaction_type": "transfer",
                    "is_fraud": idx >= 7,
                    "fraud_scenario": "FAN_OUT" if idx >= 7 else "FAN_OUT_PREP",
                }
            )
    elif scenario.startswith("Card-Testing E-Commerce"):
        merch_name = f"DigitalVault-{tag.upper()}"
        merch_iban = f"IE00ECOMLIVE{tag.upper()}"
        events = [
            {
                "transaction_id": f"live-ct1-{tag}",
                "sender": u0_name,
                "recipient": merch_name,
                "sender_iban": u0_iban,
                "recipient_iban": merch_iban,
                "amount": 1.95,
                "timestamp": base_ts.isoformat(),
                "lat": home_lat,
                "lng": home_lng,
                "city": home_city,
                "transaction_type": "e-commerce",
                "is_fraud": True,
                "fraud_scenario": "CARD_TESTING_PROBE",
            },
            {
                "transaction_id": f"live-ct2-{tag}",
                "sender": u0_name,
                "recipient": merch_name,
                "sender_iban": u0_iban,
                "recipient_iban": merch_iban,
                "amount": 1490.0,
                "timestamp": (base_ts + timedelta(minutes=3)).isoformat(),
                "lat": home_lat,
                "lng": home_lng,
                "city": home_city,
                "transaction_type": "e-commerce",
                "is_fraud": True,
                "fraud_scenario": "CARD_TESTING_DRAIN",
            },
        ]
    elif scenario.startswith("APP Scam"):
        mule_iban = f"MT00MULELIVE{tag.upper()}"
        events = [
            {
                "transaction_id": f"live-app1-{tag}",
                "sender": u0_name,
                "recipient": "",
                "sender_iban": u0_iban,
                "recipient_iban": mule_iban,
                "amount": 950.0,
                "timestamp": base_ts.isoformat(),
                "lat": home_lat,
                "lng": home_lng,
                "city": home_city,
                "transaction_type": "transfer",
                "is_fraud": True,
                "fraud_scenario": "APP_SCAM",
            },
            {
                "transaction_id": f"live-app2-{tag}",
                "sender": u0_name,
                "recipient": "",
                "sender_iban": u0_iban,
                "recipient_iban": mule_iban,
                "amount": 2450.0,
                "timestamp": (base_ts + timedelta(minutes=5)).isoformat(),
                "lat": home_lat,
                "lng": home_lng,
                "city": home_city,
                "transaction_type": "transfer",
                "is_fraud": True,
                "fraud_scenario": "APP_SCAM",
            },
        ]
    else:  # Importo Estremo Notturno
        night_ts = (max_ts + timedelta(days=1)).replace(
            hour=2,
            minute=15 + (offset % 40),
            second=0,
            microsecond=0,
        )
        events = [
            {
                "transaction_id": f"live-ext-{tag}",
                "sender": u0_name,
                "recipient": "Cayman Holdings Ltd",
                "sender_iban": u0_iban,
                "recipient_iban": f"KY00OFFSHORE{tag.upper()}",
                "amount": 14800.0,
                "timestamp": night_ts.isoformat(),
                "lat": home_lat,
                "lng": home_lng,
                "city": home_city,
                "transaction_type": "transfer",
                "is_fraud": True,
                "fraud_scenario": "EXTREME_AMOUNT",
            }
        ]

    decisions = [pipeline.process_event(ev) for ev in events]
    store.save_decisions_batch(decisions)
    store.save_metrics(pipeline.optimizer.get_metrics())
    return len(decisions)


def render_aml_graph(df: pd.DataFrame) -> go.Figure:
    g = nx.DiGraph()
    aml_edges: set[tuple[str, str]] = set()
    aml_nodes: set[str] = set()

    suspicious_patterns = {
        "AML_CYCLE",
        "FAN_OUT",
        "FAN_IN",
        "AML_RING_MEMBER",
        "SHARED_MULE",
    }

    for _, row in df.iterrows():
        src = str(row["sender_iban"])
        dst = str(row["recipient_iban"])
        if not src or not dst:
            continue
        is_suspicious = row["graph_pattern"] in suspicious_patterns
        if g.has_edge(src, dst):
            g[src][dst]["amount"] += float(row["amount"])
            g[src][dst]["count"] += 1
        else:
            g.add_edge(src, dst, amount=float(row["amount"]), count=1)
        if is_suspicious:
            aml_edges.add((src, dst))
            aml_nodes.add(src)
            aml_nodes.add(dst)
        for node in row.get("aml_cycle_nodes") or []:
            aml_nodes.add(str(node))

    if g.number_of_nodes() == 0:
        return go.Figure()

    pos = nx.spring_layout(g, seed=42, k=0.75)
    try:
        pr = nx.pagerank(g, alpha=0.85)
    except Exception:
        pr = {n: 0.05 for n in g.nodes()}

    normal_x, normal_y = [], []
    alert_x, alert_y = [], []
    for u, v in g.edges():
        x0, y0 = pos[u]
        x1, y1 = pos[v]
        if (u, v) in aml_edges or (u in aml_nodes and v in aml_nodes):
            alert_x.extend([x0, x1, None])
            alert_y.extend([y0, y1, None])
        else:
            normal_x.extend([x0, x1, None])
            normal_y.extend([y0, y1, None])

    node_x, node_y, node_color, node_size, node_text = [], [], [], [], []
    for n in g.nodes():
        x, y = pos[n]
        node_x.append(x)
        node_y.append(y)
        is_aml = n in aml_nodes
        node_color.append("#ef4444" if is_aml else "#38bdf8")
        node_size.append(16 + min(26, g.degree(n) * 3))
        node_text.append(
            f"IBAN/Entity: {n}<br>Degree: {g.degree(n)}<br>PageRank: {pr.get(n, 0.0):.4f}"
            + ("<br><b>FLAGGED AML / MULE HUB</b>" if is_aml else "")
        )

    fig = go.Figure(
        data=[
            go.Scatter(
                x=normal_x,
                y=normal_y,
                line=dict(width=1, color="rgba(148, 163, 184, 0.35)"),
                hoverinfo="none",
                mode="lines",
                name="Flussi Normali",
            ),
            go.Scatter(
                x=alert_x,
                y=alert_y,
                line=dict(width=2.5, color="#ef4444"),
                hoverinfo="none",
                mode="lines",
                name="Archi AML / Smurfing / Mule",
            ),
            go.Scatter(
                x=node_x,
                y=node_y,
                mode="markers",
                hoverinfo="text",
                text=node_text,
                name="Nodi IBAN",
                marker=dict(
                    color=node_color,
                    size=node_size,
                    line=dict(width=1.5, color="#0f172a"),
                ),
            ),
        ],
        layout=go.Layout(
            title="Rete Transazionale IBAN (NetworkX PageRank, Cicli AML & Shared Mules)",
            showlegend=True,
            hovermode="closest",
            margin=dict(b=10, l=10, r=10, t=40),
            xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            height=500,
        ),
    )
    return fig


_ACTION_SEVERITY: dict[str, int] = {"APPROVE": 0, "MFA_REQUIRED": 1, "BLOCK": 2}
_ACTION_RGB: dict[str, list[int]] = {
    "BLOCK": [239, 68, 68, 235],
    "MFA_REQUIRED": [245, 158, 11, 225],
    "APPROVE": [34, 197, 94, 175],
}


def _compute_dynamic_view_state(
    lats: list[float],
    lngs: list[float],
) -> dict[str, float]:
    """Calcola centro e zoom dinamici per inquadrare tutte le coordinate visibili (anche intercontinentali)."""
    if not lats or not lngs:
        return {"latitude": 45.0, "longitude": 10.0, "zoom": 3.0}

    min_lat, max_lat = min(lats), max(lats)
    min_lng, max_lng = min(lngs), max(lngs)
    center_lat = (min_lat + max_lat) / 2.0
    center_lng = (min_lng + max_lng) / 2.0
    span = max((max_lat - min_lat) * 1.45, max_lng - min_lng)

    if span > 110.0:
        zoom = 1.3
    elif span > 65.0:
        zoom = 1.9
    elif span > 35.0:
        zoom = 2.6
    elif span > 16.0:
        zoom = 3.6
    elif span > 6.0:
        zoom = 4.8
    elif span > 1.5:
        zoom = 6.2
    else:
        zoom = 7.8

    return {
        "latitude": round(center_lat, 4),
        "longitude": round(center_lng, 4),
        "zoom": zoom,
    }


def build_map_layers_data(
    geo_df: pd.DataFrame,
    *,
    view_mode: str = "Aggregata per Località",
    arc_mode: str = "Solo Anomalie (Impossible Travel / Alert)",
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, float]]:
    """Prepara i DataFrame per ScatterplotLayer, ArcLayer e ViewState con tooltip unificati."""
    work = geo_df.copy()
    work["action"] = work["action"].fillna("APPROVE").astype(str)
    work["risk_score"] = pd.to_numeric(work["risk_score"], errors="coerce").fillna(0.0)
    work["amount"] = pd.to_numeric(work.get("amount", 0.0), errors="coerce").fillna(0.0)
    work["speed_kmh"] = pd.to_numeric(work.get("speed_kmh", 0.0), errors="coerce").fillna(0.0)
    work["impossible_travel"] = work.get("impossible_travel", False).astype(bool)
    work["city"] = work.get("city", "N/A").fillna("N/A").astype(str)
    work["user_id"] = work.get("user_id", "N/A").fillna("N/A").astype(str)
    work["transaction_id"] = work.get("transaction_id", "N/A").fillna("N/A").astype(str)
    work["_sev"] = work["action"].map(_ACTION_SEVERITY).fillna(0).astype(int)

    # 1. Costruzione ScatterplotLayer (aggregato per località o singoli eventi con jitter)
    if view_mode == "Aggregata per Località":
        work["_lat_bin"] = work["latitude"].astype(float).round(3)
        work["_lng_bin"] = work["longitude"].astype(float).round(3)
        point_rows: list[dict[str, object]] = []
        for (lat_bin, lng_bin), grp in work.groupby(["_lat_bin", "_lng_bin"], sort=False):
            n_total = len(grp)
            n_block = int((grp["action"] == "BLOCK").sum())
            n_mfa = int((grp["action"] == "MFA_REQUIRED").sum())
            n_approve = int((grp["action"] == "APPROVE").sum())
            max_risk = float(grp["risk_score"].max())
            total_amt = float(grp["amount"].sum())

            if n_block > 0:
                worst_action = "BLOCK"
            elif n_mfa > 0:
                worst_action = "MFA_REQUIRED"
            else:
                worst_action = "APPROVE"

            city_mode = grp["city"].mode()
            city_label = str(city_mode.iloc[0]) if not city_mode.empty else "Località"
            tx_word = "transazione" if n_total == 1 else "transazioni"
            point_rows.append(
                {
                    "plot_lat": float(lat_bin),
                    "plot_lng": float(lng_bin),
                    "action": worst_action,
                    "risk_score": round(max_risk, 3),
                    "color": _ACTION_RGB[worst_action],
                    "radius": 6000.0 + math.log1p(n_total) * 7000.0 + max_risk * 14000.0,
                    "_sev": _ACTION_SEVERITY[worst_action],
                    "tooltip_header": f"📍 {city_label} — {n_total} {tx_word}",
                    "tooltip_meta": f"Stato: {worst_action} | Max Risk: {max_risk:.2f} | Totale: € {total_amt:,.2f}",
                    "tooltip_footer": f"BLOCK: {n_block} · MFA: {n_mfa} · APPROVE: {n_approve}",
                }
            )
        points_df = pd.DataFrame(point_rows).sort_values(
            by=["_sev", "risk_score"], ascending=[True, True]
        )
    else:
        ordered = work.sort_values(by=["_sev", "risk_score"], ascending=[True, True]).copy()
        coord_counts: dict[tuple[float, float], int] = {}
        plot_lats: list[float] = []
        plot_lngs: list[float] = []
        headers: list[str] = []
        metas: list[str] = []
        footers: list[str] = []
        colors: list[list[int]] = []
        radii: list[float] = []

        golden_angle = 2.399963229728653  # ~137.5° in radianti
        for _, r in ordered.iterrows():
            lat = float(r["latitude"])
            lng = float(r["longitude"])
            key = (round(lat, 4), round(lng, 4))
            idx = coord_counts.get(key, 0)
            coord_counts[key] = idx + 1
            if idx > 0:
                offset = min(0.008 * math.sqrt(idx), 0.12)
                angle = idx * golden_angle
                lat += offset * math.sin(angle)
                lng += offset * math.cos(angle)
            plot_lats.append(lat)
            plot_lngs.append(lng)

            act = str(r["action"])
            risk = float(r["risk_score"])
            amt = float(r["amount"])
            icon = "🔴" if act == "BLOCK" else ("🟠" if act == "MFA_REQUIRED" else "🟢")
            headers.append(f"{icon} {r['transaction_id']} | {r['user_id']}")
            metas.append(f"Azione: {act} (Score: {risk:.2f}) | Importo: € {amt:,.2f}")
            footers.append(f"Città: {r['city']}")
            colors.append(_ACTION_RGB.get(act, _ACTION_RGB["APPROVE"]))
            radii.append(7000.0 + risk * 18000.0)

        points_df = pd.DataFrame(
            {
                "plot_lat": plot_lats,
                "plot_lng": plot_lngs,
                "action": ordered["action"].tolist(),
                "risk_score": ordered["risk_score"].round(3).tolist(),
                "color": colors,
                "radius": radii,
                "_sev": ordered["_sev"].tolist(),
                "tooltip_header": headers,
                "tooltip_meta": metas,
                "tooltip_footer": footers,
            }
        )

    # 2. Costruzione ArcLayer semantico
    arc_rows: list[dict[str, object]] = []
    if arc_mode != "Nessun arco":
        only_anomalies = arc_mode.startswith("Solo Anomalie")
        for _, r in work.iterrows():
            plat, plng = r.get("prev_latitude"), r.get("prev_longitude")
            if pd.isna(plat) or pd.isna(plng):
                continue
            plat_f, plng_f = float(plat), float(plng)
            if abs(plat_f) <= 1e-5 and abs(plng_f) <= 1e-5:
                continue

            lat_f, lng_f = float(r["latitude"]), float(r["longitude"])
            dist = haversine_distance(plat_f, plng_f, lat_f, lng_f)
            is_it = bool(r["impossible_travel"])
            act = str(r["action"])
            is_anomalous_hop = is_it or (act in ("BLOCK", "MFA_REQUIRED") and dist > 50.0)

            if only_anomalies and not is_anomalous_hop:
                continue
            if not only_anomalies and not (dist > 50.0 or is_it):
                continue

            if is_it or act == "BLOCK":
                src_col = [56, 189, 248, 235]
                dst_col = [239, 68, 68, 245]
                width = 5
                badge = "🚨 Impossible Travel" if is_it else "🚨 Spostamento BLOCK"
            elif act == "MFA_REQUIRED":
                src_col = [56, 189, 248, 210]
                dst_col = [245, 158, 11, 230]
                width = 3
                badge = "⚠️ Spostamento MFA"
            else:
                src_col = [56, 189, 248, 90]
                dst_col = [34, 197, 94, 110]
                width = 2
                badge = "✈️ Spostamento Legittimo"

            risk = float(r["risk_score"])
            speed = float(r["speed_kmh"])
            arc_rows.append(
                {
                    "src_lng": plng_f,
                    "src_lat": plat_f,
                    "dst_lng": lng_f,
                    "dst_lat": lat_f,
                    "src_color": src_col,
                    "dst_color": dst_col,
                    "arc_width": width,
                    "action": act,
                    "tooltip_header": f"{badge} | {r['user_id']}",
                    "tooltip_meta": f"ID: {r['transaction_id']} | Azione: {act} (Score: {risk:.2f})",
                    "tooltip_footer": f"Destinazione: {r['city']} | Distanza: {dist:,.0f} km ({speed:,.0f} km/h)",
                }
            )

    arcs_df = pd.DataFrame(arc_rows)

    # 3. Auto-framing su punti + sorgenti/destinazioni degli archi visibili
    all_lats = points_df["plot_lat"].astype(float).tolist()
    all_lngs = points_df["plot_lng"].astype(float).tolist()
    if not arcs_df.empty:
        all_lats.extend(arcs_df["src_lat"].astype(float).tolist())
        all_lats.extend(arcs_df["dst_lat"].astype(float).tolist())
        all_lngs.extend(arcs_df["src_lng"].astype(float).tolist())
        all_lngs.extend(arcs_df["dst_lng"].astype(float).tolist())

    view_state = _compute_dynamic_view_state(all_lats, all_lngs)
    return points_df, arcs_df, view_state


def main() -> None:
    discovered = discover_datasets(ROOT_DIR / "data")
    if not discovered:
        discovered = [("Dataset Sintetico Base", ROOT_DIR / "data")]
    dataset_map: dict[str, Path] = {name: path for name, path in discovered}
    dataset_names = list(dataset_map.keys())

    st.markdown(
        """
        <div class="hero-banner">
            <h1>Real-Time Fraud Detection Engine v2.1</h1>
            <p>5 Pilastri: Graph AML (NetworkX) • Uber H3 &amp; Graduated Spatial • Per-Category ML/DL (River + IForest + Autoencoder) • Threat-Intel Comms (Mail/SMS/Audio STT) • Explainable AI (SHAP)</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.sidebar:
        st.header("Sorgente Dati")
        selected_dataset = st.selectbox(
            "Dataset Attivo",
            options=dataset_names,
            index=0,
        )
        selected_dir = dataset_map[selected_dataset]
        cfg, store = get_config_and_store_for_dir(str(selected_dir.resolve()))
        ensure_pipeline_initialized(selected_dataset, cfg, store)

        st.divider()
        st.header("Controlli Live")
        auto_refresh = st.toggle(
            "Auto-Refresh Live (2s)",
            value=False,
            help="Attiva durante l'esecuzione dello streaming; lascialo spento per esplorare la mappa senza reset.",
        )
        action_filter = st.multiselect(
            "Filtra per Azione",
            options=["BLOCK", "MFA_REQUIRED", "APPROVE"],
            default=["BLOCK", "MFA_REQUIRED", "APPROVE"],
        )
        user_search = st.text_input("Cerca Utente o IBAN", placeholder="es. Marco Rossi")

        st.divider()
        st.subheader("Simulatore Attacchi Live")
        selected_scenario = st.selectbox(
            "Scenario da iniettare",
            [
                "Impossible Travel (Residenza → Destinazione Remota)",
                "Money Laundering Ring (A → B → C → A)",
                "Smurfing Fan-Out (8+ destinatari)",
                "Importo Estremo Notturno",
                "Card-Testing E-Commerce (Micro-Probe → Drain)",
                "APP Scam (Bonifico verso Mule IBAN non censito)",
            ],
        )
        if st.button("Inietta Transazioni Sospette", type="primary", width="stretch"):
            n_injected = simulate_attack(selected_scenario, cfg, store)
            st.toast(f"Iniettate {n_injected} transazioni ({selected_scenario})", icon="🚨")

        if st.button("Ricalcola Dataset Selezionato", width="stretch"):
            ensure_pipeline_initialized(selected_dataset, cfg, store, force_reset=True)
            st.toast(f"Dataset '{selected_dataset}' ricalcolato in SQLite WAL.", icon="🔄")

    run_interval = "2s" if auto_refresh else None

    @st.fragment(run_every=run_interval)
    def render_live_workspace() -> None:
        records = store.get_recent_decisions(limit=100_000)
        metrics = store.get_summary_metrics()

        if not records:
            st.info(
                "Nessun evento nel database. Premi 'Ricalcola Dataset Selezionato' nella sidebar."
            )
            return

        df = pd.DataFrame(records)
        if action_filter:
            df_view = df[df["action"].isin(action_filter)].copy()
        else:
            df_view = df.copy()

        if user_search.strip():
            q = user_search.strip().lower()
            mask = (
                df_view["user_id"].str.lower().str.contains(q, na=False)
                | df_view["sender_iban"].str.lower().str.contains(q, na=False)
                | df_view["transaction_id"].str.lower().str.contains(q, na=False)
            )
            df_view = df_view[mask]

        # Banner KPI
        k1, k2, k3, k4, k5, k6 = st.columns(6)
        k1.metric("Totale Transazioni", int(metrics.get("total", len(df))))
        k2.metric("Approvate", int(metrics.get("approved", 0)))
        k3.metric("MFA Required", int(metrics.get("mfa_required", 0)))
        k4.metric("Bloccate", int(metrics.get("blocked", 0)))
        has_gt = int(metrics.get("tp", 0)) + int(metrics.get("fp", 0)) + int(metrics.get("fn", 0)) > 0
        k5.metric(
            "Precision / Recall",
            f"{metrics.get('precision', 0.0):.2f} / {metrics.get('recall', 0.0):.2f}"
            if has_gt
            else "Unlabeled",
        )
        k6.metric(
            "F1-Score",
            f"{metrics.get('f1_score', 0.0):.3f}" if has_gt else "Streaming",
        )

        tab_geo, tab_xai, tab_graph, tab_metrics = st.tabs(
            [
                "Mappa 3D & Live Feed",
                "XAI Inspector (SHAP)",
                "AML Network Graph",
                "Analytics & Optimizer",
            ]
        )

        with tab_geo:
            geo_df = df_view[(df_view["latitude"] != 0) & (df_view["longitude"] != 0)].copy()
            if not geo_df.empty:
                m_col1, m_col2, m_col3 = st.columns([1.2, 1.4, 2.0])
                with m_col1:
                    map_view_mode = st.radio(
                        "Modalità Punti",
                        options=["Aggregata per Località", "Singoli Eventi (Jitter)"],
                        horizontal=True,
                        key="map_view_mode",
                    )
                with m_col2:
                    map_arc_mode = st.selectbox(
                        "Archi di Spostamento",
                        options=[
                            "Solo Anomalie (Impossible Travel / Alert)",
                            "Tutti gli spostamenti (>50 km)",
                            "Nessun arco",
                        ],
                        index=0,
                        key="map_arc_mode",
                    )
                with m_col3:
                    st.markdown(
                        "<div style='padding-top:1.75rem;font-size:0.86rem;color:#cbd5e1;'>"
                        "🔴 <b>BLOCK</b> &nbsp;·&nbsp; 🟠 <b>MFA</b> &nbsp;·&nbsp; 🟢 <b>APPROVE</b> "
                        "&nbsp;·&nbsp; 🔵→🔴 <b>Impossible Travel / Alert</b>"
                        "</div>",
                        unsafe_allow_html=True,
                    )

                points_df, arcs_df, view_state = build_map_layers_data(
                    geo_df,
                    view_mode=map_view_mode,
                    arc_mode=map_arc_mode,
                )

                layers: list[pdk.Layer] = [
                    pdk.Layer(
                        "ScatterplotLayer",
                        data=points_df,
                        get_position="[plot_lng, plot_lat]",
                        get_fill_color="color",
                        get_line_color=[15, 23, 42, 220],
                        get_radius="radius",
                        radius_min_pixels=6,
                        radius_max_pixels=26,
                        stroked=True,
                        line_width_min_pixels=1.5,
                        pickable=True,
                        auto_highlight=True,
                    )
                ]
                if not arcs_df.empty:
                    layers.append(
                        pdk.Layer(
                            "ArcLayer",
                            data=arcs_df,
                            get_source_position="[src_lng, src_lat]",
                            get_target_position="[dst_lng, dst_lat]",
                            get_source_color="src_color",
                            get_target_color="dst_color",
                            get_width="arc_width",
                            pickable=True,
                            auto_highlight=True,
                        )
                    )

                deck = pdk.Deck(
                    map_style="https://basemaps.cartocdn.com/gl/dark-matter-gl-style/style.json",
                    initial_view_state=pdk.ViewState(
                        latitude=view_state["latitude"],
                        longitude=view_state["longitude"],
                        zoom=view_state["zoom"],
                        pitch=30,
                    ),
                    layers=layers,
                    tooltip={
                        "text": "{tooltip_header}\n{tooltip_meta}\n{tooltip_footer}",
                        "style": {
                            "backgroundColor": "#0f172a",
                            "color": "#f8fafc",
                            "border": "1px solid #334155",
                            "borderRadius": "8px",
                            "fontSize": "12px",
                        },
                    },
                )
                st.pydeck_chart(deck, width="stretch", height=460)
            else:
                st.info("Nessuna coordinata valida da mostrare sulla mappa.")

            st.subheader(f"Stream Transazioni Elaborate — {selected_dataset}")
            display_cols = [
                "transaction_id",
                "timestamp",
                "user_id",
                "city",
                "amount",
                "action",
                "risk_score",
                "graph_pattern",
                "xai_summary",
            ]
            st.dataframe(
                df_view[display_cols].head(150),
                width="stretch",
                hide_index=True,
                column_config={
                    "transaction_id": st.column_config.TextColumn("ID"),
                    "timestamp": st.column_config.TextColumn("Timestamp UTC"),
                    "user_id": st.column_config.TextColumn("Utente"),
                    "city": st.column_config.TextColumn("Città / Merchant"),
                    "amount": st.column_config.NumberColumn("Importo (€)", format="€ %.2f"),
                    "action": st.column_config.TextColumn("Azione"),
                    "risk_score": st.column_config.ProgressColumn(
                        "Risk Score", min_value=0.0, max_value=1.0, format="%.2f"
                    ),
                    "graph_pattern": st.column_config.TextColumn("Grafo AML"),
                    "xai_summary": st.column_config.TextColumn("Spiegazione XAI"),
                },
            )

        with tab_xai:
            alerts_first = pd.concat(
                [
                    df_view[df_view["action"] != "APPROVE"],
                    df_view[df_view["action"] == "APPROVE"],
                ]
            )
            tx_options = alerts_first["transaction_id"].tolist()
            if not tx_options:
                st.info("Nessuna transazione disponibile.")
            else:
                chosen_id = st.selectbox("Seleziona Transazione da Ispezionare", tx_options)
                row = df_view[df_view["transaction_id"] == chosen_id].iloc[0]

                c1, c2, c3, c4 = st.columns(4)
                c1.metric("Azione", row["action"])
                c2.metric("Risk Score", f"{row['risk_score']:.3f}")
                c3.metric("Cella Uber H3", row["h3_cell"] or "Non-Fisica")
                c4.metric(
                    "Velocità Stimata",
                    f"{row['speed_kmh']:.0f} km/h" if row["speed_kmh"] > 0 else "Locale / Remota",
                )

                st.write(f"**Sintesi:** {row['xai_summary']}")
                if row.get("reasons"):
                    st.write("**Motivi Rilevati:** " + " | ".join(str(x) for x in row["reasons"]))
                st.caption(
                    f"Breakdown Pilastri -> Grafo: `{row['graph_score']:.2f}` | "
                    f"Spaziale: `{row['spatial_score']:.2f}` | "
                    f"ML/DL: `{row['ml_score']:.2f}` (IForest `{row['iforest_score']:.2f}`, "
                    f"Autoencoder `{row['autoencoder_score']:.2f}`, River HST `{row['hst_score']:.2f}`) | "
                    f"Regole: `{row['rule_score']:.2f}`"
                )

                contribs = row.get("shap_contributions") or []
                if contribs:
                    cdf = pd.DataFrame(contribs).sort_values("impact", ascending=True)
                    cdf["Direzione"] = cdf["impact"].apply(
                        lambda v: "Aumenta Rischio" if v > 0 else "Riduce Rischio"
                    )
                    fig_shap = px.bar(
                        cdf,
                        x="impact",
                        y="feature",
                        orientation="h",
                        color="Direzione",
                        color_discrete_map={
                            "Aumenta Rischio": "#ef4444",
                            "Riduce Rischio": "#22c55e",
                        },
                        hover_data=["description", "value"],
                        title=f"Contributi Locali SHAP & Dominio — {chosen_id}",
                    )
                    fig_shap.update_layout(height=420, yaxis_title="")
                    st.plotly_chart(fig_shap, width="stretch")

        with tab_graph:
            fig_graph = render_aml_graph(df)
            st.plotly_chart(fig_graph, width="stretch")

            aml_rows = df[df["graph_pattern"] != "NONE"]
            if not aml_rows.empty:
                st.subheader("Pattern Topologici Rilevati")
                st.dataframe(
                    aml_rows[
                        [
                            "transaction_id",
                            "sender_iban",
                            "recipient_iban",
                            "amount",
                            "graph_pattern",
                            "aml_cycle_nodes",
                        ]
                    ],
                    width="stretch",
                    hide_index=True,
                )
            else:
                st.info("Nessuna anomalia topologica rilevata finora.")

        with tab_metrics:
            col_left, col_right = st.columns(2)
            with col_left:
                fig_hist = px.histogram(
                    df,
                    x="risk_score",
                    nbins=25,
                    color="action",
                    color_discrete_map={
                        "APPROVE": "#22c55e",
                        "MFA_REQUIRED": "#f59e0b",
                        "BLOCK": "#ef4444",
                    },
                    title="Distribuzione Risk Score & Soglie Adattive",
                )
                fig_hist.add_vline(
                    x=float(metrics.get("mfa_threshold", 0.45)),
                    line_dash="dash",
                    line_color="#f59e0b",
                    annotation_text="MFA",
                )
                fig_hist.add_vline(
                    x=float(metrics.get("block_threshold", 0.72)),
                    line_dash="dash",
                    line_color="#ef4444",
                    annotation_text="BLOCK",
                )
                st.plotly_chart(fig_hist, width="stretch")

            with col_right:
                cm_data = [
                    [int(metrics.get("tn", 0)), int(metrics.get("fp", 0))],
                    [int(metrics.get("fn", 0)), int(metrics.get("tp", 0))],
                ]
                fig_cm = px.imshow(
                    cm_data,
                    x=["Predetto Legittimo", "Predetto Frode"],
                    y=["Reale Legittimo", "Reale Frode"],
                    text_auto=True,
                    color_continuous_scale="Blues",
                    title="Confusion Matrix Live (Ground Truth)",
                )
                st.plotly_chart(fig_cm, width="stretch")

            if "fraud_scenario" in df.columns:
                scenario_df = (
                    df[(df["fraud_scenario"] != "") & (df["fraud_scenario"] != "LEGITIMATE")]
                    .groupby(["fraud_scenario", "action"], as_index=False)
                    .size()
                )
                if not scenario_df.empty:
                    fig_scen = px.bar(
                        scenario_df,
                        x="fraud_scenario",
                        y="size",
                        color="action",
                        barmode="stack",
                        color_discrete_map={
                            "APPROVE": "#22c55e",
                            "MFA_REQUIRED": "#f59e0b",
                            "BLOCK": "#ef4444",
                        },
                        title="Copertura per Archetipo di Frode",
                    )
                    st.plotly_chart(fig_scen, width="stretch")

            st.divider()
            st.subheader("Esporta Report Validazione (CSV / JSON)")
            df_export = df.copy()
            for col in df_export.columns:
                if df_export[col].apply(lambda v: isinstance(v, (list, dict))).any():
                    df_export[col] = df_export[col].apply(
                        lambda v: json.dumps(v, ensure_ascii=False)
                        if isinstance(v, (list, dict))
                        else v
                    )
            csv_bytes = df_export.to_csv(index=False).encode("utf-8")

            action_breakdown = (
                {str(k): int(v) for k, v in df["action"].value_counts().items()}
                if "action" in df.columns
                else {}
            )
            scenario_breakdown: dict[str, dict[str, int]] = {}
            if "fraud_scenario" in df.columns:
                for scen_val, grp in df.groupby("fraud_scenario"):
                    scen_key = str(scen_val or "UNLABELED")
                    scenario_breakdown[scen_key] = {
                        str(act): int(cnt) for act, cnt in grp["action"].value_counts().items()
                    }
            report_payload = {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "dataset": selected_dataset,
                "summary": metrics,
                "action_breakdown": action_breakdown,
                "scenario_breakdown": scenario_breakdown,
                "total_decisions": len(records),
                "decisions": records,
            }
            json_bytes = json.dumps(report_payload, indent=2, ensure_ascii=False).encode("utf-8")

            safe_slug = (
                "".join(
                    ch if (ch.isalnum() or ch in "-_") else "_"
                    for ch in selected_dataset.lower()
                ).strip("_")
                or "dataset"
            )
            dl_col1, dl_col2 = st.columns(2)
            with dl_col1:
                st.download_button(
                    label="Scarica Report Validazione (CSV)",
                    data=csv_bytes,
                    file_name=f"fraud_report_{safe_slug}.csv",
                    mime="text/csv; charset=utf-8",
                    key="dl_report_csv",
                    width="stretch",
                )
            with dl_col2:
                st.download_button(
                    label="Scarica Report Validazione (JSON)",
                    data=json_bytes,
                    file_name=f"fraud_report_{safe_slug}.json",
                    mime="application/json; charset=utf-8",
                    key="dl_report_json",
                    width="stretch",
                )

    render_live_workspace()


if __name__ == "__main__":
    main()
