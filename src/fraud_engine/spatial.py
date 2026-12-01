"""Pilastro 2: Spatial Context, Uber H3 Geofencing, Timeline GPS Causale e Impossible Travel."""

from __future__ import annotations

import math
import unicodedata
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, Literal

import h3

from .schemas import LocationPing

EARTH_RADIUS_KM = 6371.0

PHYSICAL_TX_TYPES: frozenset[str] = frozenset(
    {
        "in-person",
        "in-person payment",
        "withdrawal",
        "atm",
        "pos",
        "card_present",
        "physical",
    }
)

CITY_COORDS: dict[str, tuple[float, float]] = {
    "milano": (45.4642, 9.1900),
    "milan": (45.4642, 9.1900),
    "roma": (41.9028, 12.4964),
    "rome": (41.9028, 12.4964),
    "torino": (45.0703, 7.6869),
    "turin": (45.0703, 7.6869),
    "napoli": (40.8518, 14.2681),
    "naples": (40.8518, 14.2681),
    "firenze": (43.7696, 11.2558),
    "florence": (43.7696, 11.2558),
    "bologna": (44.4949, 11.3426),
    "berlin": (52.5200, 13.4050),
    "berlino": (52.5200, 13.4050),
    "audincourt": (47.4836, 6.8403),
    "hampstead": (51.5541, -0.1744),
    "london": (51.5074, -0.1278),
    "londra": (51.5074, -0.1278),
    "paris": (48.8566, 2.3522),
    "parigi": (48.8566, 2.3522),
    "dietzenbach": (50.0100, 8.7800),
    "essen": (51.4556, 7.0116),
    "frankfurt am main": (50.1109, 8.6821),
    "frankfurt": (50.1109, 8.6821),
    "koln": (50.9375, 6.9603),
    "köln": (50.9375, 6.9603),
    "zurich": (47.3769, 8.5417),
    "zurigo": (47.3769, 8.5417),
    "new york": (40.7128, -74.0060),
    "tokyo": (35.6762, 139.6503),
    "singapore": (1.3521, 103.8198),
}


SpatialSeverity = Literal[
    "NONE",
    "NEW_ZONE",
    "FOREIGN_ATM_SINGLE",
    "FOREIGN_ATM_BURST",
    "IMPOSSIBLE_TRAVEL",
]


def normalize_city_key(city: str) -> str:
    """Estrae e normalizza il prefisso cittadino canonico (es. 'Bremen - ATM ...' -> 'bremen')."""
    if not city:
        return ""
    prefix = city.split(" - ")[0].strip()
    return unicodedata.normalize("NFC", prefix).lower()


def is_physical_transaction(
    transaction_type: str,
    has_explicit_coords: bool = False,
    has_gps_history: bool = False,
) -> bool:
    """Determina se la transazione implica presenza fisica reale o coordinate GPS esplicite (solo senza storico GPS)."""
    tx_norm = unicodedata.normalize("NFC", transaction_type or "").strip().lower()
    if tx_norm in PHYSICAL_TX_TYPES:
        return True
    if has_explicit_coords and not has_gps_history:
        return True
    return False


def haversine_distance(lat1: float, lng1: float, lat2: float, lng2: float) -> float:
    """Calcola la distanza geodetica (km) in O(1) senza dipendenze esterne."""
    lat1_rad = math.radians(lat1)
    lat2_rad = math.radians(lat2)
    delta_lat = math.radians(lat2 - lat1)
    delta_lng = math.radians(lng2 - lng1)

    a = (
        math.sin(delta_lat / 2.0) ** 2
        + math.cos(lat1_rad) * math.cos(lat2_rad) * math.sin(delta_lng / 2.0) ** 2
    )
    c = 2.0 * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))
    return EARTH_RADIUS_KM * c


def resolve_coordinates(
    lat: float | None,
    lng: float | None,
    city: str = "",
    fallback_lat: float | None = None,
    fallback_lng: float | None = None,
    city_coords: dict[str, tuple[float, float]] | None = None,
) -> tuple[float, float]:
    """Risolve coordinate mancanti usando lookup città dinamico o residenza utente."""
    if lat is not None and lng is not None and (abs(lat) > 1e-6 or abs(lng) > 1e-6):
        return float(lat), float(lng)

    lookup = city_coords if city_coords is not None else CITY_COORDS
    city_clean = normalize_city_key(city)
    if city_clean and city_clean in lookup:
        return lookup[city_clean]

    if fallback_lat is not None and fallback_lng is not None:
        if abs(fallback_lat) > 1e-6 or abs(fallback_lng) > 1e-6:
            return float(fallback_lat), float(fallback_lng)

    return 0.0, 0.0


@dataclass(slots=True)
class _UserSpatialState:
    habitual_cells: set[str]
    gps_pings: list[tuple[datetime, float, float, str]] = field(default_factory=list)
    ping_cursor: int = 0
    gps_cells_seen: set[str] = field(default_factory=set)
    gps_cities_seen: set[str] = field(default_factory=set)
    last_gps_lat: float | None = None
    last_gps_lng: float | None = None
    last_gps_timestamp: datetime | None = None
    last_gps_city: str = ""
    last_lat: float | None = None
    last_lng: float | None = None
    last_timestamp: datetime | None = None
    last_city: str = ""
    foreign_atm_timestamps: deque[datetime] = field(default_factory=deque)


@dataclass(slots=True)
class SpatialEvaluation:
    latitude: float
    longitude: float
    prev_latitude: float | None
    prev_longitude: float | None
    h3_cell: str
    is_new_h3_zone: bool
    distance_from_home_km: float
    distance_from_last_km: float
    speed_kmh: float
    impossible_travel: bool
    spatial_score: float
    reason: str
    spatial_severity: SpatialSeverity = "NONE"


class SpatialContextEngine:
    """Motore geospaziale basato su celle esagonali Uber H3 e timeline causale utente."""

    def __init__(
        self,
        h3_resolution: int = 7,
        h3_disk_k: int = 2,
        impossible_travel_speed_kmh: float = 850.0,
        min_travel_distance_km: float = 20.0,
    ) -> None:
        self.h3_resolution = h3_resolution
        self.h3_disk_k = h3_disk_k
        self.impossible_travel_speed_kmh = impossible_travel_speed_kmh
        self.min_travel_distance_km = min_travel_distance_km
        self.city_coords: dict[str, tuple[float, float]] = dict(CITY_COORDS)
        self._users: dict[str, _UserSpatialState] = {}

    def register_city(self, city: str, lat: float, lng: float) -> None:
        """Registra dinamicamente le coordinate centroide di una città."""
        if abs(lat) < 1e-6 and abs(lng) < 1e-6:
            return
        city_key = normalize_city_key(city)
        if city_key:
            self.city_coords[city_key] = (float(lat), float(lng))

    def _get_or_create_state(self, user_key: str) -> _UserSpatialState:
        if user_key not in self._users:
            self._users[user_key] = _UserSpatialState(habitual_cells=set())
        return self._users[user_key]

    def _cell_disk(self, lat: float, lng: float) -> tuple[str, set[str]]:
        cell = h3.latlng_to_cell(lat, lng, self.h3_resolution)
        disk = set(h3.grid_disk(cell, self.h3_disk_k))
        return cell, disk

    def seed_from_pings(
        self,
        pings: Iterable[LocationPing],
        biotag_to_key: dict[str, str],
    ) -> int:
        """Indicizza cronologicamente i ping GPS per utente (zero look-ahead) e impara i centroidi città."""
        sorted_pings = sorted(pings, key=lambda p: p.timestamp)
        city_accum: dict[str, list[tuple[float, float]]] = defaultdict(list)

        count = 0
        for ping in sorted_pings:
            bio_nfc = unicodedata.normalize("NFC", ping.biotag)
            user_key = biotag_to_key.get(bio_nfc) or biotag_to_key.get(ping.biotag) or bio_nfc
            state = self._get_or_create_state(user_key)
            city_key = normalize_city_key(ping.city)
            if city_key and (abs(ping.lat) > 1e-6 or abs(ping.lng) > 1e-6):
                city_accum[city_key].append((ping.lat, ping.lng))
            state.gps_pings.append((ping.timestamp, ping.lat, ping.lng, city_key))
            count += 1

        for city_key, pts in city_accum.items():
            mean_lat = sum(p[0] for p in pts) / len(pts)
            mean_lng = sum(p[1] for p in pts) / len(pts)
            self.city_coords[city_key] = (mean_lat, mean_lng)

        return count

    def seed_user_residence(
        self,
        user_key: str,
        lat: float,
        lng: float,
        city: str = "",
    ) -> None:
        """Aggiunge l'area di residenza alle celle abituali H3 e registra la città."""
        if abs(lat) < 1e-6 and abs(lng) < 1e-6:
            return
        if city:
            self.register_city(city, lat, lng)
        state = self._get_or_create_state(user_key)
        _, disk = self._cell_disk(lat, lng)
        state.habitual_cells.update(disk)

    def _advance_pings_to(self, state: _UserSpatialState, timestamp: datetime) -> None:
        """Avanza il cursore GPS utente fino a ping_ts <= timestamp senza alcun look-ahead futuro."""
        n_pings = len(state.gps_pings)
        while state.ping_cursor < n_pings and state.gps_pings[state.ping_cursor][0] <= timestamp:
            p_ts, p_lat, p_lng, p_city = state.gps_pings[state.ping_cursor]
            _, disk = self._cell_disk(p_lat, p_lng)
            state.habitual_cells.update(disk)
            state.gps_cells_seen.update(disk)
            if p_city:
                state.gps_cities_seen.add(p_city)
            state.last_gps_timestamp = p_ts
            state.last_gps_lat = p_lat
            state.last_gps_lng = p_lng
            state.last_gps_city = p_city
            state.ping_cursor += 1

    def evaluate_and_update(
        self,
        user_key: str,
        lat: float | None,
        lng: float | None,
        city: str,
        timestamp: datetime,
        home_lat: float | None = None,
        home_lng: float | None = None,
        update_habitual: bool = True,
        transaction_type: str = "in-person",
    ) -> SpatialEvaluation:
        """Valuta contesto H3 e velocità di spostamento solo su transazioni fisiche confermate."""
        state = self._get_or_create_state(user_key)
        self._advance_pings_to(state, timestamp)

        has_gps_history = (
            state.ping_cursor > 0
            and state.last_gps_lat is not None
            and state.last_gps_lng is not None
        )
        has_explicit_coords = (
            lat is not None and lng is not None and (abs(lat) > 1e-6 or abs(lng) > 1e-6)
        )
        if not is_physical_transaction(
            transaction_type,
            has_explicit_coords=has_explicit_coords,
            has_gps_history=has_gps_history,
        ):
            display_lat = float(home_lat) if home_lat is not None else 0.0
            display_lng = float(home_lng) if home_lng is not None else 0.0
            return SpatialEvaluation(
                latitude=display_lat,
                longitude=display_lng,
                prev_latitude=None,
                prev_longitude=None,
                h3_cell="",
                is_new_h3_zone=False,
                distance_from_home_km=0.0,
                distance_from_last_km=0.0,
                speed_kmh=0.0,
                impossible_travel=False,
                spatial_score=0.0,
                reason="",
                spatial_severity="NONE",
            )

        resolved_lat, resolved_lng = resolve_coordinates(
            lat,
            lng,
            city,
            fallback_lat=home_lat,
            fallback_lng=home_lng,
            city_coords=self.city_coords,
        )

        has_coords = abs(resolved_lat) > 1e-6 or abs(resolved_lng) > 1e-6
        if has_coords:
            h3_cell, disk = self._cell_disk(resolved_lat, resolved_lng)
        else:
            h3_cell, disk = "", set()

        is_new_h3_zone = bool(
            has_coords and state.habitual_cells and h3_cell not in state.habitual_cells
        )

        has_home = (
            home_lat is not None
            and home_lng is not None
            and (abs(home_lat) > 1e-6 or abs(home_lng) > 1e-6)
        )
        distance_from_home_km = 0.0
        if has_coords and has_home:
            assert home_lat is not None and home_lng is not None
            distance_from_home_km = haversine_distance(
                home_lat, home_lng, resolved_lat, resolved_lng
            )

        # Seleziona l'ancora fisica confermata più recente <= timestamp tra GPS ping e tx fisica confermata
        candidates: list[tuple[datetime, float, float, str]] = []
        if (
            state.last_gps_timestamp is not None
            and state.last_gps_lat is not None
            and state.last_gps_lng is not None
            and state.last_gps_timestamp <= timestamp
        ):
            candidates.append(
                (
                    state.last_gps_timestamp,
                    state.last_gps_lat,
                    state.last_gps_lng,
                    state.last_gps_city,
                )
            )
        if (
            state.last_timestamp is not None
            and state.last_lat is not None
            and state.last_lng is not None
            and state.last_timestamp <= timestamp
        ):
            candidates.append(
                (state.last_timestamp, state.last_lat, state.last_lng, state.last_city)
            )

        prev_lat: float | None = None
        prev_lng: float | None = None
        prev_city = ""
        anchor_ts: datetime | None = None
        if candidates:
            anchor_ts, prev_lat, prev_lng, prev_city = max(candidates, key=lambda item: item[0])

        distance_from_last_km = 0.0
        speed_kmh = 0.0
        impossible_travel = False

        if has_coords and prev_lat is not None and prev_lng is not None and anchor_ts is not None:
            distance_from_last_km = haversine_distance(
                prev_lat, prev_lng, resolved_lat, resolved_lng
            )
            hours_elapsed = (timestamp - anchor_ts).total_seconds() / 3600.0
            if hours_elapsed > 0 and distance_from_last_km >= self.min_travel_distance_km:
                speed_kmh = distance_from_last_km / hours_elapsed
                if speed_kmh > self.impossible_travel_speed_kmh:
                    impossible_travel = True
            elif (
                hours_elapsed == 0.0
                and distance_from_last_km >= self.min_travel_distance_km * 5.0
            ):
                speed_kmh = 9999.0
                impossible_travel = True

        dist_from_gps = 0.0
        if has_coords and has_gps_history:
            assert state.last_gps_lat is not None and state.last_gps_lng is not None
            dist_from_gps = haversine_distance(
                state.last_gps_lat, state.last_gps_lng, resolved_lat, resolved_lng
            )

        city_clean = normalize_city_key(city)
        tx_norm = unicodedata.normalize("NFC", transaction_type or "").strip().lower()
        seen_in_gps = (h3_cell in state.gps_cells_seen) or (
            bool(city_clean) and city_clean in state.gps_cities_seen
        )

        is_foreign_atm = bool(
            has_coords
            and tx_norm in {"withdrawal", "atm"}
            and has_gps_history
            and not seen_in_gps
            and distance_from_home_km > 300.0
            and dist_from_gps > 300.0
        )
        burst_count = 0
        if is_foreign_atm:
            while (
                state.foreign_atm_timestamps
                and (timestamp - state.foreign_atm_timestamps[0]).total_seconds() >= 3600.0
            ):
                state.foreign_atm_timestamps.popleft()
            state.foreign_atm_timestamps.append(timestamp)
            burst_count = len(state.foreign_atm_timestamps)

        spatial_score = 0.0
        reason = ""
        spatial_severity: SpatialSeverity = "NONE"
        if impossible_travel:
            spatial_score = 0.95
            spatial_severity = "IMPOSSIBLE_TRAVEL"
            reason = (
                f"Impossible Travel: {distance_from_last_km:.0f} km in "
                f"{speed_kmh:.0f} km/h ({prev_city or 'prev'} -> {city or 'curr'})"
            )
        elif is_foreign_atm:
            prev_lat = state.last_gps_lat
            prev_lng = state.last_gps_lng
            distance_from_last_km = dist_from_gps
            if burst_count >= 2:
                impossible_travel = True
                spatial_score = 0.92
                spatial_severity = "FOREIGN_ATM_BURST"
                reason = (
                    f"Foreign ATM Burst ({burst_count} prelievi in < 60 min in zona estera mai visitata): "
                    f"{city or h3_cell} ({dist_from_gps:.0f} km dall'ultimo ping GPS "
                    f"{state.last_gps_city or 'noto'})"
                )
            elif 0 <= timestamp.hour < 5:
                impossible_travel = True
                spatial_score = 0.88
                spatial_severity = "FOREIGN_ATM_BURST"
                reason = (
                    f"Cloned-Card / Nocturnal Foreign ATM Mismatch: prelievo notturno "
                    f"({timestamp:%H:%M}) in zona mai visitata ({city or h3_cell}, "
                    f"{dist_from_gps:.0f} km dall'ultimo ping GPS {state.last_gps_city or 'noto'})"
                )
            else:
                impossible_travel = False
                spatial_score = 0.52
                spatial_severity = "FOREIGN_ATM_SINGLE"
                reason = (
                    f"Foreign ATM Single: primo prelievo diurno in zona estera mai visitata "
                    f"({city or h3_cell}, {dist_from_gps:.0f} km dall'ultimo ping GPS "
                    f"{state.last_gps_city or 'noto'}, {speed_kmh:.0f} km/h)"
                )
        elif is_new_h3_zone and distance_from_home_km > 300.0:
            spatial_score = 0.35
            spatial_severity = "NEW_ZONE"
            reason = (
                f"Nuova zona geografica H3 ({city or h3_cell}, "
                f"{distance_from_home_km:.0f} km da casa)"
            )
        elif is_new_h3_zone:
            spatial_score = 0.15
            spatial_severity = "NEW_ZONE"
            reason = f"Cella H3 fuori dal geofence abituale ({city or h3_cell})"

        # Anti-poisoning: MAI aggiornare ancora fisica o celle abituali su zone lontane non confermate da GPS
        if has_gps_history:
            unconfirmed_distant_zone = is_new_h3_zone and dist_from_gps > 150.0
        elif has_home:
            unconfirmed_distant_zone = is_new_h3_zone and distance_from_home_km > 300.0
        else:
            unconfirmed_distant_zone = False

        if (
            has_coords
            and not impossible_travel
            and not unconfirmed_distant_zone
            and spatial_severity != "FOREIGN_ATM_SINGLE"
        ):
            if state.last_timestamp is None or timestamp >= state.last_timestamp:
                state.last_lat = resolved_lat
                state.last_lng = resolved_lng
                state.last_timestamp = timestamp
                state.last_city = city_clean or city
            if update_habitual:
                state.habitual_cells.update(disk)

        return SpatialEvaluation(
            latitude=resolved_lat,
            longitude=resolved_lng,
            prev_latitude=prev_lat,
            prev_longitude=prev_lng,
            h3_cell=h3_cell,
            is_new_h3_zone=is_new_h3_zone,
            distance_from_home_km=round(distance_from_home_km, 2),
            distance_from_last_km=round(distance_from_last_km, 2),
            speed_kmh=round(speed_kmh, 2),
            impossible_travel=impossible_travel,
            spatial_score=round(spatial_score, 3),
            reason=reason,
            spatial_severity=spatial_severity,
        )
