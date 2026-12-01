"""Pilastro 4: Explainable AI con SHAP TreeExplainer + driver semantici."""

from __future__ import annotations

import numpy as np
import shap

from .ml_engine import FEATURE_NAMES, HybridAnomalyEngine, MLScoreResult
from .schemas import FeatureContribution

FEATURE_LABELS_IT: dict[str, str] = {
    "amount_log": "Importo Transazione",
    "amount_vs_user_ratio": "Rapporto vs Media Utente",
    "hour_sin": "Fascia Oraria (Sin)",
    "hour_cos": "Fascia Oraria (Cos)",
    "distance_home_log": "Distanza da Casa",
    "vulnerability_score": "Profilo Vulnerabilità",
}


class FraudExplainer:
    """Genera spiegazioni locali SHAP + fattori di dominio per ogni transazione."""

    def __init__(self) -> None:
        self._cached_version: int = -1
        self._tree_explainer: shap.TreeExplainer | None = None

    def _get_explainer(self, ml_engine: HybridAnomalyEngine) -> shap.TreeExplainer | None:
        if not ml_engine.is_ensemble_fitted or ml_engine.iforest is None:
            return None
        if self._tree_explainer is None or self._cached_version != ml_engine.model_version:
            self._tree_explainer = shap.TreeExplainer(ml_engine.iforest)
            self._cached_version = ml_engine.model_version
        return self._tree_explainer

    def explain(
        self,
        ml_engine: HybridAnomalyEngine,
        ml_result: MLScoreResult,
        amount: float,
        distance_home_km: float,
        graph_score: float,
        graph_reason: str,
        spatial_score: float,
        spatial_reason: str,
        spend_salary_ratio: float,
        is_night: bool,
        is_extreme_amount: bool = False,
    ) -> tuple[list[FeatureContribution], str]:
        """Calcola i contributi SHAP e restituisce breakdown + sintesi testuale."""
        contributions: list[FeatureContribution] = []
        explainer = self._get_explainer(ml_engine)

        if explainer is not None:
            x_scaled = ml_engine.scaler.transform(
                np.asarray([ml_result.feature_vector], dtype=float)
            )
            raw_shap = explainer.shap_values(x_scaled)
            if isinstance(raw_shap, list):
                raw_shap = raw_shap[0]
            shap_vec = np.asarray(raw_shap, dtype=float).reshape(-1)
            for idx, feat_name in enumerate(FEATURE_NAMES):
                # In IsolationForest valori decision_function negativi = anomalia -> invertiamo il segno
                risk_impact = round(-float(shap_vec[idx]), 4)
                val = round(float(ml_result.feature_vector[idx]), 3)
                contributions.append(
                    FeatureContribution(
                        feature=FEATURE_LABELS_IT.get(feat_name, feat_name),
                        value=val,
                        impact=risk_impact,
                        description=self._describe_ml_feature(
                            feat_name, amount, distance_home_km, ml_result
                        ),
                    )
                )
        else:
            # Fallback warm-up deterministico prima del fit iniziale di IsolationForest
            amt_imp = round(min(0.5, ml_result.amount_zscore / 8.0), 4)
            dist_imp = round(min(0.4, distance_home_km / 2000.0), 4)
            contributions.append(
                FeatureContribution(
                    feature="Importo Transazione",
                    value=round(amount, 2),
                    impact=amt_imp,
                    description=f"{amount:.2f} € (media utente {ml_result.user_avg_amount:.0f} €)",
                )
            )
            contributions.append(
                FeatureContribution(
                    feature="Distanza da Casa",
                    value=round(distance_home_km, 2),
                    impact=dist_imp,
                    description=f"{distance_home_km:.0f} km dalla residenza",
                )
            )

        # Contributi espliciti di dominio (Grafo, Spaziale, Regole) per visione unificata
        if graph_score > 0.0:
            contributions.append(
                FeatureContribution(
                    feature="AML Graph Analysis",
                    value=round(graph_score, 3),
                    impact=round(graph_score * 0.85, 4),
                    description=graph_reason or "Anomalia topologica su rete IBAN",
                )
            )
        if spatial_score > 0.0:
            contributions.append(
                FeatureContribution(
                    feature="Geofencing H3 & Velocità",
                    value=round(spatial_score, 3),
                    impact=round(spatial_score * 0.85, 4),
                    description=spatial_reason or "Spostamento geografico anomalo",
                )
            )
        if is_extreme_amount:
            contributions.append(
                FeatureContribution(
                    feature="Soglia Importo Estremo",
                    value=round(amount, 2),
                    impact=0.55,
                    description=f"{amount:.2f} € oltre soglia critica",
                )
            )
        if spend_salary_ratio > 0.15:
            contributions.append(
                FeatureContribution(
                    feature="Rapporto Spesa / Stipendio",
                    value=round(spend_salary_ratio * 100.0, 1),
                    impact=round(min(0.45, spend_salary_ratio * 0.45), 4),
                    description=f"{spend_salary_ratio * 100:.0f}% dello stipendio mensile",
                )
            )
        if is_night:
            contributions.append(
                FeatureContribution(
                    feature="Orario Notturno",
                    value=1.0,
                    impact=0.08,
                    description="Transazione effettuata in fascia notturna (23:00-05:00)",
                )
            )

        contributions.sort(key=lambda c: abs(c.impact), reverse=True)
        positive_drivers = [
            c
            for c in contributions
            if c.impact > 0.02
            and not (c.feature == "Distanza da Casa" and distance_home_km < 10.0)
            and not (c.feature in {"Fascia Oraria (Sin)", "Fascia Oraria (Cos)"} and abs(c.impact) < 0.15)
        ]
        if not positive_drivers:
            positive_drivers = [c for c in contributions if c.impact > 0.02]
        if not positive_drivers:
            summary = "Pattern coerente con il profilo storico dell'utente."
        else:
            top = ", ".join(f"{c.feature}: {c.description}" for c in positive_drivers[:3])
            summary = f"Driver principali -> {top}"
        return contributions, summary

    @staticmethod
    def _describe_ml_feature(
        feat_name: str,
        amount: float,
        distance_home_km: float,
        ml_result: MLScoreResult,
    ) -> str:
        if feat_name == "amount_log":
            return f"{amount:.2f} €"
        if feat_name == "amount_vs_user_ratio":
            ratio = amount / max(ml_result.user_avg_amount, 20.0)
            return f"{ratio:.1f}x rispetto alla media ({ml_result.user_avg_amount:.0f} €)"
        if feat_name == "distance_home_log":
            return f"{distance_home_km:.0f} km dalla residenza"
        if feat_name in {"hour_sin", "hour_cos"}:
            return "Pattern circadiano orario"
        return "Indice vulnerabilità profilo"
