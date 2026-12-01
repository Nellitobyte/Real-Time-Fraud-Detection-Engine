"""Pipeline unificata end-to-end per batch, streaming e simulazione."""

from __future__ import annotations

import csv
import json
import threading
import unicodedata
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import FraudConfig
from .graph import TemporalTransactionGraph
from .ml_engine import HybridAnomalyEngine
from .optimizer import AdaptiveDecisionOptimizer
from .schemas import (
    FeatureContribution,
    FraudDecision,
    LocationPing,
    TransactionEvent,
    UserProfile,
)
from .spatial import SpatialContextEngine, haversine_distance, normalize_city_key
from .xai import FraudExplainer


def _compact_key(text: str) -> str:
    return unicodedata.normalize("NFC", text).lower().replace(" ", "").replace("-", "")


class FraudDetectionPipeline:
    """Orchestratore thread-safe dei pilastri antifrode (Grafo, Spaziale, ML, Threat-Intel, XAI)."""

    def __init__(self, config: FraudConfig | None = None) -> None:
        self.config = config or FraudConfig()
        self._lock = threading.RLock()

        self.users_by_key: dict[str, UserProfile] = {}
        self.biotag_to_user_key: dict[str, str] = {}
        self._registered_users: list[UserProfile] = []
        self._registered_canonical_keys: set[str] = set()

        # Tracking online per Card-Testing e APP Scam su beneficiari non censiti
        self._recent_ecommerce: dict[
            str, deque[tuple[datetime, str, str, str, float]]
        ] = defaultdict(deque)
        self._verified_counterparties: set[str] = set()
        self._unverified_transfers: dict[
            tuple[str, str], list[tuple[datetime, float]]
        ] = defaultdict(list)

        self.spatial = SpatialContextEngine(
            h3_resolution=self.config.h3_resolution,
            h3_disk_k=self.config.h3_disk_k,
            impossible_travel_speed_kmh=self.config.impossible_travel_speed_kmh,
            min_travel_distance_km=self.config.min_travel_distance_km,
        )
        self.graph = TemporalTransactionGraph(
            aml_window_hours=self.config.aml_window_hours,
            aml_min_edge_amount=self.config.aml_min_edge_amount,
            fan_window_hours=self.config.fan_window_hours,
            fan_out_threshold=self.config.fan_out_threshold,
            fan_in_threshold=self.config.fan_in_threshold,
        )
        self.ml = HybridAnomalyEngine(
            warmup_samples=self.config.ml_warmup_samples,
            retrain_interval=self.config.ml_retrain_interval,
            window_size=self.config.ml_window_size,
            contamination=self.config.iforest_contamination,
        )
        self.explainer = FraudExplainer()
        self.optimizer = AdaptiveDecisionOptimizer(
            mfa_threshold=self.config.mfa_threshold,
            block_threshold=self.config.block_threshold,
        )
        self.comms: Any = self._init_comms_engine()

    def _init_comms_engine(self) -> Any:
        """Importa pigramente CommsThreatIntelEngine se disponibile."""
        try:
            from .comms import CommsThreatIntelEngine

            return CommsThreatIntelEngine(window_hours=self.config.comms_window_hours)
        except Exception:
            return None

    def _ensure_comms_loaded(self, data_dir: Path) -> int:
        if self.comms is None:
            self.comms = self._init_comms_engine()
        if self.comms is None:
            return 0
        try:
            return int(
                self.comms.load_from_dir(
                    data_dir=data_dir,
                    users=self._registered_users,
                    biotag_to_key=self.biotag_to_user_key,
                )
            )
        except Exception:
            return 0

    def _prelink_biotags_from_pings(self, pings: list[LocationPing]) -> None:
        """Collega deterministicamente i biotag di locations.json agli UserProfile prima della tx #1."""
        if not self._registered_users or not pings:
            return

        pings_by_bio: dict[str, list[LocationPing]] = defaultdict(list)
        for p in pings:
            pings_by_bio[p.biotag].append(p)

        for biotag, bio_pings in pings_by_bio.items():
            if biotag in self.biotag_to_user_key:
                continue
            parts = biotag.split("-")
            if len(parts) < 4:
                continue
            hex_by = parts[2].upper()
            city3 = unicodedata.normalize("NFC", parts[3]).upper()
            sample_ping = bio_pings[0]

            matched_user: UserProfile | None = None
            for u in self._registered_users:
                if f"{u.birth_year:X}".upper() != hex_by:
                    continue
                res_city_nfc = unicodedata.normalize("NFC", u.residence.city).upper()
                dist_km = (
                    haversine_distance(
                        u.residence.lat, u.residence.lng, sample_ping.lat, sample_ping.lng
                    )
                    if (abs(u.residence.lat) > 1e-6 or abs(u.residence.lng) > 1e-6)
                    else 9999.0
                )
                if res_city_nfc[:3] == city3 or dist_km < 30.0:
                    matched_user = u
                    break

            if matched_user is not None:
                canonical_key = matched_user.iban or matched_user.user_id or matched_user.full_name
                if not matched_user.biotag:
                    matched_user.biotag = biotag
                self.users_by_key[biotag] = matched_user
                self.users_by_key[_compact_key(biotag)] = matched_user
                self.biotag_to_user_key[biotag] = canonical_key

    def load_reference_data(
        self,
        users_path: Path | None = None,
        locations_path: Path | None = None,
    ) -> tuple[int, int]:
        """Carica utenti, pre-collega i biotag, indicizza i ping GPS e carica la Threat-Intel Comms."""
        u_path = users_path or self.config.users_file
        l_path = locations_path or self.config.locations_file

        users_loaded = 0
        if u_path.exists():
            raw_users = json.loads(u_path.read_text(encoding="utf-8-sig"))
            if isinstance(raw_users, dict) and "users" in raw_users:
                raw_users = raw_users["users"]
            if isinstance(raw_users, list):
                for item in raw_users:
                    user = UserProfile.model_validate(item)
                    self.register_user(user, is_registered=True)
                    users_loaded += 1

        pings_loaded = 0
        if l_path.exists():
            raw_pings = json.loads(l_path.read_text(encoding="utf-8-sig"))
            if isinstance(raw_pings, list):
                pings = [LocationPing.model_validate(p) for p in raw_pings]
                self._prelink_biotags_from_pings(pings)
                pings_loaded = self.spatial.seed_from_pings(pings, self.biotag_to_user_key)

        comms_dir = u_path.parent if u_path.exists() else (self.config.data_dir or Path("data"))
        self._ensure_comms_loaded(comms_dir)

        return users_loaded, pings_loaded

    def register_user(self, user: UserProfile, is_registered: bool = True) -> None:
        canonical_key = user.iban or user.user_id or user.full_name
        candidates = {
            canonical_key,
            user.user_id,
            user.iban,
            user.biotag,
            user.full_name,
            user.full_name.lower(),
            _compact_key(user.full_name),
        }
        if user.biotag:
            candidates.add(_compact_key(user.biotag))
        for key in candidates:
            if key:
                self.users_by_key[key] = user
        if user.biotag:
            self.biotag_to_user_key[user.biotag] = canonical_key
        if is_registered:
            if canonical_key not in self._registered_canonical_keys:
                self._registered_users.append(user)
                self._registered_canonical_keys.add(canonical_key)
        self.spatial.seed_user_residence(
            canonical_key,
            user.residence.lat,
            user.residence.lng,
            city=user.residence.city,
        )

    def _lookup_user(self, *raw_keys: str) -> UserProfile | None:
        for raw_key in raw_keys:
            if not raw_key:
                continue
            if raw_key in self.users_by_key:
                return self.users_by_key[raw_key]
            compact = _compact_key(raw_key)
            if compact in self.users_by_key:
                return self.users_by_key[compact]
        return None

    def _bind_user_aliases(
        self,
        user: UserProfile,
        identifier: str,
        iban: str,
    ) -> None:
        """Collega dinamicamente IBAN secondari o biotag a un UserProfile registrato."""
        canonical_key = user.iban or user.user_id or user.full_name
        if canonical_key not in self._registered_canonical_keys:
            return
        if iban and iban not in self.users_by_key:
            self.users_by_key[iban] = user
        if (
            identifier
            and not identifier.upper().startswith("EMP")
            and identifier not in self.users_by_key
        ):
            self.users_by_key[identifier] = user
            self.users_by_key[_compact_key(identifier)] = user
            if "-" in identifier and len(identifier.split("-")) >= 4:
                self.biotag_to_user_key[identifier] = canonical_key
                if not user.biotag:
                    user.biotag = identifier

    def _resolve_user(self, event: TransactionEvent) -> tuple[str, UserProfile, bool]:
        user = self._lookup_user(event.sender_iban, event.sender)
        if user is not None:
            canonical_key = user.iban or user.user_id or user.full_name
            is_reg = canonical_key in self._registered_canonical_keys
            if is_reg:
                self._bind_user_aliases(user, event.sender, event.sender_iban)
            return canonical_key, user, is_reg

        # Profilo dinamico per dataset custom terzi (zero falsi blocchi su utenti non censiti)
        fallback_key = event.sender_iban or event.sender or "DYNAMIC_USER"
        dynamic_user = UserProfile(
            user_id=fallback_key,
            first_name=event.sender or fallback_key,
            last_name="",
            iban=event.sender_iban or fallback_key,
            salary=36000.0,
            vulnerability_score=0.40,
        )
        self.register_user(dynamic_user, is_registered=False)
        return fallback_key, dynamic_user, False

    def _resolve_recipient_key(self, event: TransactionEvent) -> tuple[str, bool]:
        rec_user = self._lookup_user(event.recipient_iban, event.recipient)
        if rec_user is not None:
            canonical_rec = rec_user.iban or rec_user.user_id or rec_user.full_name
            is_reg_rec = canonical_rec in self._registered_canonical_keys
            if is_reg_rec:
                self._bind_user_aliases(rec_user, event.recipient, event.recipient_iban)
            return canonical_rec, is_reg_rec
        return event.recipient_iban or event.recipient or "UNKNOWN_RECIPIENT", False

    @staticmethod
    def _is_incoming_payroll(event: TransactionEvent) -> bool:
        sender_up = event.sender.upper()
        desc_low = event.description.lower()
        return (
            sender_up.startswith("EMP")
            or "salary payment" in desc_low
            or ("stipendio" in desc_low and event.transaction_type.lower() == "transfer")
        )

    def _approve_incoming_payroll(self, event: TransactionEvent) -> FraudDecision:
        rec_user = self._lookup_user(event.recipient_iban, event.recipient)
        if rec_user is not None:
            self._bind_user_aliases(rec_user, event.recipient, event.recipient_iban)
            user_label = rec_user.full_name or rec_user.user_id
            rec_iban = rec_user.iban or event.recipient_iban or event.recipient
            city = rec_user.residence.city or event.city or "Unknown"
            lat = rec_user.residence.lat
            lng = rec_user.residence.lng
        else:
            user_label = event.recipient or event.sender or "Payroll Recipient"
            rec_iban = event.recipient_iban or event.recipient
            city = event.city or "Unknown"
            lat = float(event.latitude or 0.0)
            lng = float(event.longitude or 0.0)

        risk_score = 0.02
        self.optimizer.record_outcome(
            risk_score=risk_score,
            action="APPROVE",
            actual_fraud=event.is_fraud_ground_truth,
        )
        return FraudDecision(
            transaction_id=event.transaction_id,
            timestamp=event.timestamp,
            user_id=user_label,
            sender_iban=event.sender_iban or event.sender,
            recipient_iban=rec_iban,
            amount=round(event.amount, 2),
            city=city,
            latitude=lat,
            longitude=lng,
            action="APPROVE",
            risk_score=risk_score,
            risk_score_100=2.0,
            reasons=["Accredito stipendio verificato"],
            xai_summary="Accredito stipendio ricorrente verificato verso conto utente.",
            shap_contributions=[
                FeatureContribution(
                    feature="Accredito Stipendio",
                    value=round(event.amount, 2),
                    impact=-0.25,
                    description="Bonifico payroll in ingresso da datore di lavoro",
                )
            ],
            is_fraud_ground_truth=event.is_fraud_ground_truth,
            fraud_scenario=event.fraud_scenario,
        )

    def process_event(self, raw_event: TransactionEvent | dict[str, Any]) -> FraudDecision:
        """Valuta una singola transazione attraverso tutti i pilastri in modo atomico."""
        event = (
            raw_event
            if isinstance(raw_event, TransactionEvent)
            else TransactionEvent.model_validate(raw_event)
        )

        with self._lock:
            # Esenzione accrediti stipendio in ingresso (nessun falso blocco o poisoning outbound)
            if self._is_incoming_payroll(event):
                return self._approve_incoming_payroll(event)

            sender_key, user, is_registered_sender = self._resolve_user(event)
            recipient_key, is_registered_recipient = self._resolve_recipient_key(event)

            tx_type_low = event.transaction_type.strip().lower()
            desc_low = event.description.lower()

            # Registra controparti strutturate (es. affitti ricorrenti, utenze, direct debit con recipient_id)
            if event.recipient and event.recipient_iban:
                if tx_type_low in {"direct debit", "transfer"} and "rent payment" in desc_low:
                    self._verified_counterparties.add(recipient_key)

            is_unregistered_transfer = bool(
                tx_type_low == "transfer"
                and is_registered_sender
                and event.recipient == ""
                and event.recipient_iban != ""
                and not is_registered_recipient
                and recipient_key not in self._verified_counterparties
            )

            # Pilastro 1: Analisi Grafo Temporale (Zero Data Leakage)
            graph_res = self.graph.ingest_and_analyze(
                sender=sender_key,
                recipient=recipient_key,
                amount=event.amount,
                timestamp=event.timestamp,
                tx_id=event.transaction_id,
                transaction_type=event.transaction_type,
                is_unverified_external=is_unregistered_transfer,
            )

            # Pilastro 2: Spatial Context H3 & Impossible Travel (solo transazioni fisiche)
            spatial_res = self.spatial.evaluate_and_update(
                user_key=sender_key,
                lat=event.latitude,
                lng=event.longitude,
                city=event.city,
                timestamp=event.timestamp,
                home_lat=user.residence.lat,
                home_lng=user.residence.lng,
                update_habitual=(graph_res.graph_score < 0.8 and event.amount < 2000.0),
                transaction_type=event.transaction_type,
            )

            # Pilastro 3: Streaming ML (River) + Ensemble (IForest & Autoencoder)
            vuln_score = float(user.vulnerability_score or 0.4)
            default_avg = min(350.0, max(120.0, user.monthly_salary * 0.12))
            ml_res = self.ml.score_transaction(
                user_key=sender_key,
                amount=event.amount,
                hour=event.timestamp.hour,
                distance_home_km=spatial_res.distance_from_home_km,
                vulnerability_score=vuln_score,
                default_avg_amount=default_avg,
                transaction_type=event.transaction_type,
            )

            # Threat Intelligence Comms (Phishing / Smishing / Vishing causale <= 72h)
            comms_exp: Any = None
            if self.comms is None:
                self.comms = self._init_comms_engine()
            if self.comms is not None and is_registered_sender:
                try:
                    comms_exp = self.comms.evaluate_exposure(
                        user_key=sender_key,
                        timestamp=event.timestamp,
                        recipient_iban=event.recipient_iban,
                        amount=event.amount,
                    )
                except Exception:
                    comms_exp = None

            has_recent_lure = bool(comms_exp is not None and comms_exp.has_recent_lure)
            direct_lure_match = bool(comms_exp is not None and comms_exp.direct_entity_match)

            # Regole deterministiche e comportamentali di dominio
            spend_salary_ratio = event.amount / user.monthly_salary
            is_night = event.timestamp.hour >= 23 or event.timestamp.hour < 5
            is_recurring_rent = (
                tx_type_low == "transfer"
                and bool(event.recipient)
                and "rent payment" in desc_low
            )

            rule_score = 0.0
            escalation_floor = 0.0
            reasons: list[str] = []
            extra_contributions: list[FeatureContribution] = []

            if graph_res.reason:
                reasons.append(graph_res.reason)
            if spatial_res.reason:
                reasons.append(spatial_res.reason)

            # 1) Regole rapporto spesa / stipendio (escludendo canoni di affitto contrattuali verificati)
            if event.amount > self.config.extreme_amount_threshold:
                rule_score += 0.50
                reasons.append(
                    f"Importo estremo ({event.amount:.2f} € > "
                    f"{self.config.extreme_amount_threshold:.0f} €)"
                )
            elif not is_recurring_rent:
                if spend_salary_ratio > 1.0:
                    rule_score += 0.58
                    reasons.append(
                        f"Spesa superiore allo stipendio mensile ({spend_salary_ratio * 100:.0f}%)"
                    )
                    if ml_res.ml_score >= 0.55 or ml_res.amount_zscore >= 5.0:
                        escalation_floor = max(escalation_floor, 0.55)
                elif spend_salary_ratio > self.config.high_spend_salary_ratio:
                    rule_score += 0.24
                    reasons.append(
                        f"Spesa elevata ({spend_salary_ratio * 100:.0f}% stipendio mensile)"
                    )
                elif spend_salary_ratio > self.config.elevated_spend_salary_ratio:
                    rule_score += 0.10

            if is_night and (event.amount > 1000.0 or spatial_res.is_new_h3_zone):
                rule_score += 0.15
                reasons.append("Transazione notturna in contesto insolito")

            # 2) E-Commerce Card-Testing Micro-Probe + Rapid High-Value Drain
            is_card_testing_probe = False
            is_card_testing_drain = False
            if tx_type_low == "e-commerce":
                ecom_q = self._recent_ecommerce[sender_key]
                while (
                    ecom_q
                    and (event.timestamp - ecom_q[0][0]).total_seconds() > 4.0 * 3600.0
                ):
                    ecom_q.popleft()

                merch_city = normalize_city_key(event.city)

                if event.amount > 250.0:
                    for prev_ts, prev_rec_key, prev_rec_id, prev_city, prev_amt in ecom_q:
                        dt_sec = (event.timestamp - prev_ts).total_seconds()
                        same_merchant = (
                            (bool(recipient_key) and recipient_key == prev_rec_key)
                            or (bool(event.recipient) and event.recipient == prev_rec_id)
                            or (bool(merch_city) and merch_city == prev_city)
                        )
                        if (
                            0.0 <= dt_sec <= 7200.0
                            and 0.0 < prev_amt < 10.0
                            and event.amount >= 20.0 * prev_amt
                            and same_merchant
                        ):
                            is_card_testing_drain = True
                            rule_score = max(rule_score, 0.95)
                            escalation_floor = max(escalation_floor, 0.92)
                            reasons.append("Card-Testing + High-Value Drain rilevato")
                            extra_contributions.append(
                                FeatureContribution(
                                    feature="Card-Testing Drain",
                                    value=round(event.amount / max(prev_amt, 0.01), 1),
                                    impact=0.82,
                                    description=(
                                        f"Addebito {event.amount:.2f} € subito dopo micro-probe "
                                        f"di {prev_amt:.2f} € sullo stesso merchant"
                                    ),
                                )
                            )
                            break

                if (
                    not is_card_testing_drain
                    and 0.0 < event.amount < 5.00
                    and is_registered_sender
                    and (ml_res.user_avg_amount >= 25.0 or has_recent_lure)
                ):
                    is_card_testing_probe = True
                    rule_score = max(rule_score, 0.55)
                    escalation_floor = max(escalation_floor, 0.52)
                    reasons.append("Micro-transazione e-commerce sospetta (Card-Testing probe)")
                    extra_contributions.append(
                        FeatureContribution(
                            feature="Card-Testing Micro-Probe",
                            value=round(event.amount, 2),
                            impact=0.48,
                            description=(
                                f"Micro-addebito test carta ({event.amount:.2f} €) anomalo "
                                f"rispetto al profilo utente"
                            ),
                        )
                    )

                ecom_q.append(
                    (event.timestamp, recipient_key, event.recipient, merch_city, event.amount)
                )

            # 3) Social-Engineered APP Scam / Unregistered External Beneficiary Transfers
            if is_unregistered_transfer:
                pair_key = (sender_key, recipient_key)
                prev_unv = self._unverified_transfers[pair_key]
                is_repeat_or_escalating = len(prev_unv) >= 1

                rule_score = max(rule_score, 0.58)
                escalation_floor = max(escalation_floor, 0.52)
                reasons.append(
                    "Bonifico verso beneficiario esterno non censito in rubrica (APP Scam risk)"
                )

                app_impact = 0.50
                if is_repeat_or_escalating:
                    prev_amt = prev_unv[-1][1]
                    rule_score = min(1.0, rule_score + 0.28)
                    if event.amount >= prev_amt * 0.95 or len(prev_unv) >= 2:
                        escalation_floor = max(escalation_floor, 0.78)
                    else:
                        escalation_floor = max(escalation_floor, 0.72)
                    app_impact = 0.72
                    reasons.append(
                        f"Campagna ripetuta/crescente su IBAN non verificato "
                        f"(#{len(prev_unv) + 1} bonifico)"
                    )

                extra_contributions.append(
                    FeatureContribution(
                        feature="Beneficiario Non Censito (APP)",
                        value=float(len(prev_unv) + 1),
                        impact=app_impact,
                        description="Bonifico verso IBAN esterno privo di recipient_id verificato",
                    )
                )
                prev_unv.append((event.timestamp, event.amount))

            # 4) Correlazione causale Threat-Intelligence (Comms: Mail / SMS / Audio)
            is_foreign_atm_single = spatial_res.spatial_severity == "FOREIGN_ATM_SINGLE"
            if is_foreign_atm_single:
                if has_recent_lure:
                    escalation_floor = max(escalation_floor, 0.85)
                else:
                    escalation_floor = max(escalation_floor, 0.52)
                    extra_contributions.append(
                        FeatureContribution(
                            feature="Prelievo ATM Estero Isolato",
                            value=round(spatial_res.distance_from_last_km, 1),
                            impact=0.45,
                            description=spatial_res.reason
                            or "Primo prelievo ATM in zona estera mai visitata (richiede MFA)",
                        )
                    )

            has_structural_anomaly = (
                is_unregistered_transfer
                or is_card_testing_probe
                or is_card_testing_drain
                or spatial_res.impossible_travel
                or is_foreign_atm_single
            )
            if direct_lure_match and comms_exp is not None:
                rule_score = max(rule_score, 0.90)
                escalation_floor = max(escalation_floor, 0.90)
                lure_msg = comms_exp.reason or "Match diretto IBAN/importo con payload Phishing/BEC"
                reasons.append(f"Threat-Intel Match: {lure_msg}")
                extra_contributions.append(
                    FeatureContribution(
                        feature="Threat-Intel Comms",
                        value=round(float(comms_exp.lure_score), 2),
                        impact=0.80,
                        description=lure_msg,
                    )
                )
            elif has_recent_lure and has_structural_anomaly and comms_exp is not None:
                rule_score = min(1.0, rule_score + 0.20)
                escalation_floor = (
                    max(escalation_floor + 0.20, 0.74)
                    if escalation_floor > 0.0
                    else 0.0
                )
                lure_msg = (
                    comms_exp.reason
                    or "Preceduto da tentativo di Phishing/Smishing/Vishing (<=72h)"
                )
                reasons.append(f"Correlazione Threat-Intel: {lure_msg}")
                extra_contributions.append(
                    FeatureContribution(
                        feature="Threat-Intel Comms",
                        value=round(float(comms_exp.lure_score), 2),
                        impact=0.35,
                        description=lure_msg,
                    )
                )

            if ml_res.ml_score >= 0.65:
                reasons.append(
                    f"Anomalia ML/DL (score={ml_res.ml_score:.2f}, z={ml_res.amount_zscore:.1f})"
                )
            elif ml_res.amount_zscore >= 3.5:
                reasons.append(
                    f"Scostamento importo {ml_res.amount_zscore:.1f}σ dal profilo utente"
                )

            rule_score = min(1.0, rule_score)

            # Aggregazione pesata + escalation deterministiche ad alta confidenza
            combined = (
                0.35 * graph_res.graph_score
                + 0.30 * spatial_res.spatial_score
                + 0.25 * ml_res.ml_score
                + 0.35 * rule_score
            )
            if has_recent_lure and has_structural_anomaly:
                combined += 0.20
            if graph_res.graph_score >= 0.80:
                combined = max(combined, 0.90)
            if spatial_res.impossible_travel:
                combined = max(combined, 0.88)
            if event.amount > self.config.extreme_amount_threshold:
                combined = max(combined, 0.74)
            if escalation_floor > 0.0:
                combined = max(combined, escalation_floor)

            risk_score = round(max(0.0, min(1.0, combined)), 4)
            action = self.optimizer.decide_action(risk_score)
            self.optimizer.record_outcome(
                risk_score=risk_score,
                action=action,
                actual_fraud=event.is_fraud_ground_truth,
            )

            # Aggiorna i modelli solo se la transazione non è sospetta/bloccata (evita model poisoning)
            if action == "APPROVE" or (
                action == "MFA_REQUIRED"
                and not is_unregistered_transfer
                and not is_card_testing_probe
                and not is_foreign_atm_single
            ):
                self.ml.learn_transaction(
                    user_key=sender_key,
                    amount=event.amount,
                    distance_home_km=spatial_res.distance_from_home_km,
                    feature_vector=ml_res.feature_vector,
                    transaction_type=event.transaction_type,
                    exclude_user_baseline=is_recurring_rent,
                    description=event.description,
                )

            # Pilastro 4: Explainable AI (SHAP) + driver di dominio/Threat-Intel
            contributions, xai_summary = self.explainer.explain(
                ml_engine=self.ml,
                ml_result=ml_res,
                amount=event.amount,
                distance_home_km=spatial_res.distance_from_home_km,
                graph_score=graph_res.graph_score,
                graph_reason=graph_res.reason,
                spatial_score=spatial_res.spatial_score,
                spatial_reason=spatial_res.reason,
                spend_salary_ratio=0.0 if is_recurring_rent else spend_salary_ratio,
                is_night=is_night and (event.amount > 1000.0 or spatial_res.is_new_h3_zone),
                is_extreme_amount=(event.amount > self.config.extreme_amount_threshold),
            )
            if extra_contributions:
                contributions = sorted(
                    [*extra_contributions, *contributions],
                    key=lambda c: abs(c.impact),
                    reverse=True,
                )
                top_pos = [c for c in contributions if c.impact > 0.05][:3]
                if top_pos:
                    xai_summary = "Driver principali -> " + ", ".join(
                        f"{c.feature}: {c.description}" for c in top_pos
                    )

            return FraudDecision(
                transaction_id=event.transaction_id,
                timestamp=event.timestamp,
                user_id=user.full_name or sender_key,
                sender_iban=sender_key,
                recipient_iban=recipient_key,
                amount=round(event.amount, 2),
                city=event.city or user.residence.city or "Unknown",
                latitude=spatial_res.latitude,
                longitude=spatial_res.longitude,
                prev_latitude=spatial_res.prev_latitude,
                prev_longitude=spatial_res.prev_longitude,
                h3_cell=spatial_res.h3_cell,
                action=action,
                risk_score=risk_score,
                risk_score_100=round(risk_score * 100.0, 2),
                graph_score=graph_res.graph_score,
                spatial_score=spatial_res.spatial_score,
                ml_score=ml_res.ml_score,
                rule_score=round(rule_score, 3),
                iforest_score=ml_res.iforest_score,
                autoencoder_score=ml_res.autoencoder_score,
                hst_score=ml_res.hst_score,
                impossible_travel=spatial_res.impossible_travel,
                speed_kmh=spatial_res.speed_kmh,
                is_new_h3_zone=spatial_res.is_new_h3_zone,
                aml_cycle_nodes=graph_res.cycle_nodes,
                graph_pattern=graph_res.pattern,
                reasons=reasons or ["Standard processing"],
                xai_summary=xai_summary,
                shap_contributions=contributions,
                is_fraud_ground_truth=event.is_fraud_ground_truth,
                fraud_scenario=event.fraud_scenario,
            )

    def run_csv(self, csv_path: Path | None = None) -> list[FraudDecision]:
        """Processa in ordine cronologico un intero dataset CSV."""
        target = csv_path or self.config.transactions_file
        if not target.exists():
            raise FileNotFoundError(f"Dataset CSV non trovato: {target}")

        events: list[TransactionEvent] = []
        with open(target, "r", encoding="utf-8-sig", errors="replace") as handle:
            reader = csv.DictReader(line.replace("\0", "") for line in handle)
            for row in reader:
                events.append(TransactionEvent.model_validate(row))

        events.sort(key=lambda e: e.timestamp)
        return [self.process_event(ev) for ev in events]
