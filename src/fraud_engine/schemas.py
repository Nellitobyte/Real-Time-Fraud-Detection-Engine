"""Schemi Pydantic v2 per ingestione, validazione ed esito decisionale."""

from __future__ import annotations

import unicodedata
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator


def _nfc_clean(val: Any) -> str:
    """Pulisce stringhe e applica normalizzazione Unicode NFC canonica."""
    if val is None:
        return ""
    return unicodedata.normalize("NFC", str(val).strip())


def normalize_timestamp(value: Any) -> datetime:
    """Normalizza qualsiasi timestamp (ISO string o datetime) in datetime naive UTC."""
    if value is None or value == "":
        return datetime.now(timezone.utc).replace(tzinfo=None)
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            return value.astimezone(timezone.utc).replace(tzinfo=None)
        return value

    text = str(value).strip().strip("'\"")
    if not text:
        return datetime.now(timezone.utc).replace(tzinfo=None)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is not None:
            return dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                return datetime.strptime(text[:19], fmt)
            except ValueError:
                continue
    return datetime.now(timezone.utc).replace(tzinfo=None)


def estimate_vulnerability_from_text(description: str) -> float:
    """Stima deterministica dello score di vulnerabilità (0.1 - 1.0) dal profilo multilingua."""
    if not description:
        return 0.40
    lower = unicodedata.normalize("NFC", description).lower()
    score = 0.40
    risk_keywords = {
        "phishing": 0.20,
        "susceptible": 0.18,
        "suscettibile": 0.18,
        "leichtgläubig": 0.16,
        "verwundbar": 0.14,
        "50 prozent": 0.14,
        "piège": 0.15,
        "pièges": 0.15,
        "confiance": 0.12,
        "trop confiante": 0.12,
        "trop confiant": 0.12,
        "fiducia": 0.12,
        "fiducioso": 0.12,
        "vertrauensvoll": 0.12,
        "leggerezza": 0.10,
        "ingannare": 0.15,
        "lure": 0.14,
        "suspicious link": 0.16,
        "dubious link": 0.16,
        "trusting online": 0.14,
    }
    safe_keywords = {
        "caution": -0.08,
        "prudenza": -0.08,
        "vorsicht": -0.08,
        "scettico": -0.10,
        "metodico": -0.05,
    }
    for kw, delta in risk_keywords.items():
        if kw in lower:
            score += delta
    for kw, delta in safe_keywords.items():
        if kw in lower:
            score += delta
    return round(max(0.10, min(1.0, score)), 3)


class Residence(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    city: str = ""
    lat: float = 0.0
    lng: float = 0.0

    @field_validator("city", mode="before")
    @classmethod
    def _clean_city(cls, val: Any) -> str:
        return _nfc_clean(val)

    @field_validator("lat", "lng", mode="before")
    @classmethod
    def _coerce_float(cls, val: Any) -> float:
        if val is None or val == "":
            return 0.0
        return float(val)


class UserProfile(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    user_id: str = ""
    first_name: str = ""
    last_name: str = ""
    birth_year: int = 1990
    salary: float = 30000.0
    job: str = ""
    iban: str = ""
    biotag: str = ""
    residence: Residence = Field(default_factory=Residence)
    vulnerability_score: float | None = None
    description: str = ""

    @field_validator(
        "user_id",
        "first_name",
        "last_name",
        "job",
        "iban",
        "biotag",
        "description",
        mode="before",
    )
    @classmethod
    def _clean_user_str(cls, val: Any) -> str:
        return _nfc_clean(val)

    def model_post_init(self, __context: Any) -> None:
        if not self.user_id:
            self.user_id = self.iban or self.full_name or "UNKNOWN"
        if self.vulnerability_score is None:
            self.vulnerability_score = estimate_vulnerability_from_text(self.description)
        else:
            self.vulnerability_score = max(0.0, min(1.0, float(self.vulnerability_score)))

    @property
    def full_name(self) -> str:
        return f"{self.first_name} {self.last_name}".strip()

    @property
    def monthly_salary(self) -> float:
        return max(self.salary / 12.0, 500.0)


class LocationPing(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    biotag: str
    timestamp: datetime
    lat: float
    lng: float
    city: str = ""

    @field_validator("biotag", "city", mode="before")
    @classmethod
    def _clean_ping_str(cls, val: Any) -> str:
        return _nfc_clean(val)

    @field_validator("timestamp", mode="before")
    @classmethod
    def _parse_ts(cls, val: Any) -> datetime:
        return normalize_timestamp(val)

    @field_validator("lat", "lng", mode="before")
    @classmethod
    def _parse_coord(cls, val: Any) -> float:
        return float(val)


class TransactionEvent(BaseModel):
    """Schema di ingresso tollerante ad alias standard e dataset custom terzi."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    transaction_id: str = Field(
        validation_alias=AliasChoices(
            "transaction_id", "TransactionID", "id", "\ufefftransaction_id"
        )
    )
    sender: str = Field(
        default="",
        validation_alias=AliasChoices("sender", "Sender", "sender_id", "from_user"),
    )
    recipient: str = Field(
        default="",
        validation_alias=AliasChoices("recipient", "Recipient", "recipient_id", "to_user"),
    )
    sender_iban: str = Field(
        default="",
        validation_alias=AliasChoices("sender_iban", "from_iban"),
    )
    recipient_iban: str = Field(
        default="",
        validation_alias=AliasChoices("recipient_iban", "to_iban"),
    )
    amount: float = Field(
        validation_alias=AliasChoices("amount", "Amount"),
    )
    timestamp: datetime = Field(
        validation_alias=AliasChoices("timestamp", "Timestamp", "time", "Time"),
    )
    latitude: float | None = Field(
        default=None,
        validation_alias=AliasChoices("latitude", "lat", "Lat"),
    )
    longitude: float | None = Field(
        default=None,
        validation_alias=AliasChoices("longitude", "lng", "lon", "Lng"),
    )
    city: str = Field(
        default="",
        validation_alias=AliasChoices("city", "City", "location"),
    )
    transaction_type: str = Field(
        default="transfer",
        validation_alias=AliasChoices("transaction_type", "category"),
    )
    payment_method: str = "card"
    description: str = Field(
        default="",
        validation_alias=AliasChoices("description", "Description", "memo", "notes"),
    )
    balance_after: float | None = Field(
        default=None,
        validation_alias=AliasChoices("balance_after", "balance"),
    )
    is_fraud_ground_truth: bool | None = Field(
        default=None,
        validation_alias=AliasChoices("is_fraud", "is_fraud_ground_truth"),
    )
    fraud_scenario: str = ""

    @field_validator(
        "transaction_id",
        "sender",
        "recipient",
        "sender_iban",
        "recipient_iban",
        "city",
        "transaction_type",
        "payment_method",
        "description",
        "fraud_scenario",
        mode="before",
    )
    @classmethod
    def _clean_str(cls, val: Any) -> str:
        return _nfc_clean(val)

    @field_validator("amount", mode="before")
    @classmethod
    def _parse_amount(cls, val: Any) -> float:
        if val is None or val == "":
            return 0.0
        return max(0.0, float(val))

    @field_validator("latitude", "longitude", "balance_after", mode="before")
    @classmethod
    def _parse_opt_float(cls, val: Any) -> float | None:
        if val is None or val == "":
            return None
        return float(val)

    @field_validator("timestamp", mode="before")
    @classmethod
    def _parse_tx_ts(cls, val: Any) -> datetime:
        return normalize_timestamp(val)

    @field_validator("is_fraud_ground_truth", mode="before")
    @classmethod
    def _parse_opt_bool(cls, val: Any) -> bool | None:
        if val is None or val == "":
            return None
        if isinstance(val, bool):
            return val
        lower = str(val).strip().lower()
        if lower in {"1", "true", "yes", "si"}:
            return True
        if lower in {"0", "false", "no"}:
            return False
        return None


class FeatureContribution(BaseModel):
    model_config = ConfigDict(extra="ignore")

    feature: str
    value: float
    impact: float
    description: str


class FraudDecision(BaseModel):
    model_config = ConfigDict(extra="ignore")

    transaction_id: str
    timestamp: datetime
    user_id: str
    sender_iban: str
    recipient_iban: str
    amount: float
    city: str
    latitude: float
    longitude: float
    prev_latitude: float | None = None
    prev_longitude: float | None = None
    h3_cell: str = ""
    action: Literal["APPROVE", "MFA_REQUIRED", "BLOCK"]
    risk_score: float
    risk_score_100: float
    graph_score: float = 0.0
    spatial_score: float = 0.0
    ml_score: float = 0.0
    rule_score: float = 0.0
    iforest_score: float = 0.0
    autoencoder_score: float = 0.0
    hst_score: float = 0.0
    impossible_travel: bool = False
    speed_kmh: float = 0.0
    is_new_h3_zone: bool = False
    aml_cycle_nodes: list[str] = Field(default_factory=list)
    graph_pattern: str = ""
    reasons: list[str] = Field(default_factory=list)
    xai_summary: str = ""
    shap_contributions: list[FeatureContribution] = Field(default_factory=list)
    is_fraud_ground_truth: bool | None = None
    fraud_scenario: str = ""
