"""Pilastro 3: Streaming ML (River) + Ensemble Isolation Forest & Autoencoder MLP."""

from __future__ import annotations

import math
import unicodedata
from collections import deque
from dataclasses import dataclass

import numpy as np
from river import anomaly, stats
from sklearn.ensemble import IsolationForest
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler

FEATURE_NAMES: list[str] = [
    "amount_log",
    "amount_vs_user_ratio",
    "hour_sin",
    "hour_cos",
    "distance_home_log",
    "vulnerability_score",
]

AGGREGATE_CATEGORY = "__all__"

_CATEGORY_ALIASES: dict[str, str] = {
    "in-person payment": "in-person",
    "pos": "in-person",
    "card_present": "in-person",
    "physical": "in-person",
    "atm": "withdrawal",
}


def _normalize_category(transaction_type: str | None) -> str:
    norm = unicodedata.normalize("NFC", transaction_type or "general").strip().lower()
    if not norm:
        return "general"
    return _CATEGORY_ALIASES.get(norm, norm)


@dataclass(slots=True)
class _UserProfileStats:
    amount_mean: stats.EWMean
    amount_var: stats.EWVar
    dist_mean: stats.EWMean
    tx_count: int = 0


@dataclass(slots=True)
class MLScoreResult:
    ml_score: float
    iforest_score: float
    autoencoder_score: float
    hst_score: float
    feature_vector: list[float]
    amount_zscore: float
    user_avg_amount: float
    user_std_amount: float
    user_avg_distance: float


class HybridAnomalyEngine:
    """Combina statistiche online River, HalfSpaceTrees, IsolationForest e Autoencoder MLP."""

    def __init__(
        self,
        warmup_samples: int = 30,
        retrain_interval: int = 40,
        window_size: int = 600,
        contamination: float = 0.08,
    ) -> None:
        self.warmup_samples = warmup_samples
        self.retrain_interval = retrain_interval
        self.window_size = window_size
        self.contamination = contamination

        self._user_stats: dict[tuple[str, str], _UserProfileStats] = {}
        self._window: deque[list[float]] = deque(maxlen=window_size)
        self._samples_since_fit = 0
        self.model_version = 0

        # River HalfSpaceTrees su feature normalizzate in [0.0, 1.0]
        self.hst = anomaly.HalfSpaceTrees(
            n_trees=25,
            height=8,
            window_size=250,
            limits={name: (0.0, 1.0) for name in FEATURE_NAMES},
            seed=42,
        )

        # Ensemble tabellare scikit-learn
        self.scaler = StandardScaler()
        self.iforest: IsolationForest | None = None
        self.autoencoder: MLPRegressor | None = None
        self.ae_error_p95: float = 1.0
        self.is_ensemble_fitted: bool = False

    def _get_user_stats(
        self,
        user_key: str,
        category: str = AGGREGATE_CATEGORY,
    ) -> _UserProfileStats:
        key = (user_key, category)
        if key not in self._user_stats:
            self._user_stats[key] = _UserProfileStats(
                amount_mean=stats.EWMean(fading_factor=0.15),
                amount_var=stats.EWVar(fading_factor=0.15),
                dist_mean=stats.EWMean(fading_factor=0.15),
            )
        return self._user_stats[key]

    def get_user_summary(
        self,
        user_key: str,
        default_avg_amount: float = 200.0,
        transaction_type: str = "general",
    ) -> tuple[float, float, float]:
        """Restituisce (avg_amount, std_amount, avg_distance) per coppia (utente, categoria) con fallback."""
        category = _normalize_category(transaction_type)
        st = self._user_stats.get((user_key, category))
        if category != AGGREGATE_CATEGORY and (st is None or st.tx_count < 3):
            agg = self._user_stats.get((user_key, AGGREGATE_CATEGORY))
            if agg is not None and agg.tx_count > 0:
                st = agg
        if st is None or st.tx_count == 0:
            return default_avg_amount, max(default_avg_amount * 0.5, 50.0), 10.0
        avg_amt = float(st.amount_mean.get() or default_avg_amount)
        var_amt = float(st.amount_var.get() or 0.0)
        std_amt = max(math.sqrt(max(0.0, var_amt)), 25.0)
        avg_dist = float(st.dist_mean.get() or 10.0)
        return avg_amt, std_amt, avg_dist

    @staticmethod
    def _build_feature_vector(
        amount: float,
        user_avg_amount: float,
        hour: int,
        distance_home_km: float,
        vulnerability_score: float,
    ) -> list[float]:
        amount_log = math.log1p(max(0.0, amount))
        ratio = min(amount / max(user_avg_amount, 20.0), 25.0)
        angle = math.radians((hour % 24) * 15.0)
        hour_sin = math.sin(angle)
        hour_cos = math.cos(angle)
        dist_log = math.log1p(max(0.0, distance_home_km))
        vuln = max(0.0, min(1.0, float(vulnerability_score)))
        return [amount_log, ratio, hour_sin, hour_cos, dist_log, vuln]

    @staticmethod
    def _to_bounded_dict(vec: list[float]) -> dict[str, float]:
        """Scala il vettore feature in [0.0, 1.0] per HalfSpaceTrees."""
        amount_log, ratio, hour_sin, hour_cos, dist_log, vuln = vec
        return {
            "amount_log": min(1.0, max(0.0, amount_log / 11.0)),
            "amount_vs_user_ratio": min(1.0, max(0.0, ratio / 25.0)),
            "hour_sin": (hour_sin + 1.0) / 2.0,
            "hour_cos": (hour_cos + 1.0) / 2.0,
            "distance_home_log": min(1.0, max(0.0, dist_log / 10.0)),
            "vulnerability_score": min(1.0, max(0.0, vuln)),
        }

    def score_transaction(
        self,
        user_key: str,
        amount: float,
        hour: int,
        distance_home_km: float,
        vulnerability_score: float,
        default_avg_amount: float = 200.0,
        transaction_type: str = "general",
    ) -> MLScoreResult:
        """Valuta l'anomalia PRIMA di aggiornare i modelli incrementali."""
        avg_amt, std_amt, avg_dist = self.get_user_summary(
            user_key,
            default_avg_amount,
            transaction_type=transaction_type,
        )
        vec = self._build_feature_vector(
            amount=amount,
            user_avg_amount=avg_amt,
            hour=hour,
            distance_home_km=distance_home_km,
            vulnerability_score=vulnerability_score,
        )
        bounded = self._to_bounded_dict(vec)
        hst_raw = float(self.hst.score_one(bounded))
        hst_score = max(0.0, min(1.0, hst_raw))

        amount_zscore = abs(amount - avg_amt) / max(std_amt, 25.0)
        z_component = min(1.0, amount_zscore / 6.0)

        iforest_score = 0.0
        autoencoder_score = 0.0

        if self.is_ensemble_fitted and self.iforest is not None and self.autoencoder is not None:
            x_arr = np.asarray([vec], dtype=float)
            x_scaled = self.scaler.transform(x_arr)

            # IsolationForest decision_function: valori negativi -> più anomalo
            raw_if = float(self.iforest.decision_function(x_scaled)[0])
            # Mappatura sigmoide centrata su 0: -0.25 -> ~0.88, +0.15 -> ~0.18
            iforest_score = 1.0 / (1.0 + math.exp(8.0 * raw_if))

            recon = self.autoencoder.predict(x_scaled)
            mse = float(np.mean((x_scaled - recon) ** 2))
            autoencoder_score = min(1.0, mse / max(self.ae_error_p95 * 1.5, 1e-6))

            ml_score = 0.45 * iforest_score + 0.30 * autoencoder_score + 0.25 * hst_score
        else:
            ml_score = 0.65 * z_component + 0.35 * hst_score

        ml_score = max(0.0, min(1.0, ml_score))
        return MLScoreResult(
            ml_score=round(ml_score, 3),
            iforest_score=round(iforest_score, 3),
            autoencoder_score=round(autoencoder_score, 3),
            hst_score=round(hst_score, 3),
            feature_vector=vec,
            amount_zscore=round(amount_zscore, 2),
            user_avg_amount=round(avg_amt, 2),
            user_std_amount=round(std_amt, 2),
            user_avg_distance=round(avg_dist, 2),
        )

    def learn_transaction(
        self,
        user_key: str,
        amount: float,
        distance_home_km: float,
        feature_vector: list[float],
        transaction_type: str = "general",
        exclude_user_baseline: bool = False,
        description: str = "",
    ) -> None:
        """Aggiorna profili online e ri-addestra l'ensemble micro-batch quando maturo."""
        desc_low = unicodedata.normalize("NFC", description or "").strip().lower()
        category = _normalize_category(transaction_type)
        if exclude_user_baseline or "rent payment" in desc_low or category == "rent":
            return

        target_cats = (
            (category, AGGREGATE_CATEGORY)
            if category != AGGREGATE_CATEGORY
            else (AGGREGATE_CATEGORY,)
        )
        for cat in target_cats:
            st = self._get_user_stats(user_key, cat)
            st.amount_mean.update(amount)
            st.amount_var.update(amount)
            st.dist_mean.update(distance_home_km)
            st.tx_count += 1

        bounded = self._to_bounded_dict(feature_vector)
        self.hst.learn_one(bounded)

        self._window.append(feature_vector)
        self._samples_since_fit += 1

        should_fit = (
            not self.is_ensemble_fitted and len(self._window) >= self.warmup_samples
        ) or (
            self.is_ensemble_fitted and self._samples_since_fit >= self.retrain_interval
        )

        if should_fit:
            self._fit_ensemble()

    def _fit_ensemble(self) -> None:
        if len(self._window) < 10:
            return
        x_mat = np.asarray(list(self._window), dtype=float)
        scaler = StandardScaler()
        x_scaled = scaler.fit_transform(x_mat)

        iforest = IsolationForest(
            n_estimators=100,
            contamination=self.contamination,
            random_state=42,
        )
        iforest.fit(x_scaled)

        # Autoencoder neurale compatto 6 -> 16 -> 4 -> 16 -> 6
        ae = MLPRegressor(
            hidden_layer_sizes=(16, 4, 16),
            activation="relu",
            solver="adam",
            learning_rate_init=0.005,
            tol=1e-3,
            max_iter=500,
            random_state=42,
        )
        ae.fit(x_scaled, x_scaled)
        recon = ae.predict(x_scaled)
        train_errors = np.mean((x_scaled - recon) ** 2, axis=1)
        p95 = float(np.percentile(train_errors, 95))

        self.scaler = scaler
        self.iforest = iforest
        self.autoencoder = ae
        self.ae_error_p95 = max(p95, 1e-4)
        self.is_ensemble_fitted = True
        self._samples_since_fit = 0
        self.model_version += 1
