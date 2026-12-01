"""Unit test per il Pilastro 2: Haversine, Uber H3 e Impossible Travel."""

from datetime import datetime, timedelta

from fraud_engine.schemas import LocationPing
from fraud_engine.spatial import SpatialContextEngine, haversine_distance


def test_haversine_milano_roma() -> None:
    dist = haversine_distance(45.4642, 9.1900, 41.9028, 12.4964)
    assert 470.0 <= dist <= 485.0


def test_h3_geofencing_and_impossible_travel() -> None:
    engine = SpatialContextEngine(h3_resolution=7, h3_disk_k=2, impossible_travel_speed_kmh=850.0)
    t0 = datetime(2026, 5, 10, 9, 0, 0)
    engine.seed_from_pings(
        [LocationPing(biotag="BIO-1", timestamp=t0, lat=45.4642, lng=9.1900, city="Milano")],
        {"BIO-1": "USER-1"},
    )

    # Transazione legittima vicino a Milano (entro il disco H3)
    ok_res = engine.evaluate_and_update(
        user_key="USER-1",
        lat=45.4680,
        lng=9.1950,
        city="Milano",
        timestamp=datetime(2026, 5, 15, 10, 0, 0),
        home_lat=45.4642,
        home_lng=9.1900,
    )
    assert not ok_res.impossible_travel
    assert not ok_res.is_new_h3_zone
    assert ok_res.spatial_score == 0.0

    # Transazione 15 minuti dopo a New York -> Impossible Travel (> 850 km/h)
    fraud_res = engine.evaluate_and_update(
        user_key="USER-1",
        lat=40.7128,
        lng=-74.0060,
        city="New York",
        timestamp=datetime(2026, 5, 15, 10, 15, 0),
        home_lat=45.4642,
        home_lng=9.1900,
    )
    assert fraud_res.impossible_travel is True
    assert fraud_res.is_new_h3_zone is True
    assert fraud_res.speed_kmh > 850.0
    assert fraud_res.spatial_score >= 0.90


def test_slow_travel_not_flagged_as_impossible() -> None:
    engine = SpatialContextEngine(impossible_travel_speed_kmh=850.0)
    t0 = datetime(2026, 5, 15, 8, 0, 0)
    engine.evaluate_and_update("USER-2", 45.4642, 9.1900, "Milano", t0)
    # 12 ore dopo a New York (~540 km/h < 850 km/h)
    res = engine.evaluate_and_update(
        "USER-2", 40.7128, -74.0060, "New York", t0 + timedelta(hours=12)
    )
    assert res.impossible_travel is False
