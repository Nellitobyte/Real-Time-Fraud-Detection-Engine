"""Unit test per Pilastro 3 (River + IForest + Autoencoder) e Pilastro 4 (SHAP XAI)."""

from fraud_engine.ml_engine import HybridAnomalyEngine
from fraud_engine.xai import FraudExplainer


def test_hybrid_ml_and_shap_explainability() -> None:
    engine = HybridAnomalyEngine(warmup_samples=20, retrain_interval=15)
    explainer = FraudExplainer()

    # Addestriamo su 35 transazioni normali (importi ~80-160 EUR, vicini a casa)
    for idx in range(35):
        amt = 90.0 + (idx % 6) * 12.0
        res = engine.score_transaction(
            user_key="USR-ML",
            amount=amt,
            hour=10 + (idx % 8),
            distance_home_km=3.0,
            vulnerability_score=0.3,
        )
        engine.learn_transaction("USR-ML", amt, 3.0, res.feature_vector)

    assert engine.is_ensemble_fitted is True
    assert engine.model_version >= 1

    # Valutiamo una transazione fortemente anomala
    anom = engine.score_transaction(
        user_key="USR-ML",
        amount=12000.0,
        hour=3,
        distance_home_km=4500.0,
        vulnerability_score=0.8,
    )
    assert anom.ml_score > 0.55
    assert anom.iforest_score > 0.50
    assert anom.autoencoder_score > 0.50

    contribs, summary = explainer.explain(
        ml_engine=engine,
        ml_result=anom,
        amount=12000.0,
        distance_home_km=4500.0,
        graph_score=0.0,
        graph_reason="",
        spatial_score=0.95,
        spatial_reason="Impossible Travel rilevato",
        spend_salary_ratio=4.0,
        is_night=True,
        is_extreme_amount=True,
    )
    assert len(contribs) >= 6
    assert "Driver principali" in summary
    assert any(c.impact > 0.1 for c in contribs)
