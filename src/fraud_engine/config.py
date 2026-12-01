"""Configurazione centralizzata e auto-discovery dataset del motore antifrode."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def resolve_project_root() -> Path:
    """Risolve la root del repository partendo dal modulo corrente o CWD."""
    here = Path(__file__).resolve()
    for parent in [here.parent.parent.parent, Path.cwd()]:
        if (parent / "pyproject.toml").exists() or (parent / "data").exists():
            return parent
    return Path.cwd()


def discover_datasets(root_data_dir: Path | None = None) -> list[tuple[str, Path]]:
    """Scopre automaticamente il dataset base e ogni sottocartella valida (ignorando __MACOSX)."""
    base_root = (root_data_dir or (resolve_project_root() / "data")).resolve()
    if not base_root.exists():
        return []

    discovered: list[tuple[str, Path]] = []
    seen_dirs: set[Path] = set()

    if (base_root / "transactions.csv").exists() and (base_root / "users.json").exists():
        discovered.append(("Dataset Sintetico Base", base_root))
        seen_dirs.add(base_root)

    for tx_file in sorted(base_root.rglob("transactions.csv")):
        parent = tx_file.parent.resolve()
        if parent in seen_dirs:
            continue
        if any(part == "__MACOSX" or part.startswith(".") for part in parent.parts):
            continue
        if tx_file.name.startswith("._"):
            continue
        if (parent / "users.json").exists():
            seen_dirs.add(parent)
            discovered.append((parent.name, parent))

    return discovered


@dataclass(slots=True)
class FraudConfig:
    """Parametri operativi e soglie per i pilastri antifrode."""

    project_root: Path = field(default_factory=resolve_project_root)
    data_dir: Path | None = None
    db_path: Path | None = None

    # Spatial & Impossible Travel
    impossible_travel_speed_kmh: float = 850.0
    min_travel_distance_km: float = 20.0
    h3_resolution: int = 7
    h3_disk_k: int = 2

    # Rules & Business Constraints
    extreme_amount_threshold: float = 5000.0
    high_spend_salary_ratio: float = 0.30
    elevated_spend_salary_ratio: float = 0.15

    # Graph AML
    aml_window_hours: float = 72.0
    aml_min_edge_amount: float = 100.0
    fan_window_hours: float = 0.5
    fan_out_threshold: int = 8
    fan_in_threshold: int = 8

    # Threat Intelligence Comms Window
    comms_window_hours: float = 72.0

    # Streaming ML & DL
    ml_warmup_samples: int = 30
    ml_retrain_interval: int = 40
    ml_window_size: int = 600
    iforest_contamination: float = 0.08

    # Decision Thresholds
    mfa_threshold: float = 0.45
    block_threshold: float = 0.72

    def __post_init__(self) -> None:
        env_data = os.getenv("FRAUD_DATA_DIR")
        if self.data_dir is None:
            self.data_dir = Path(env_data) if env_data else (self.project_root / "data")
        else:
            self.data_dir = Path(self.data_dir)

        env_db = os.getenv("FRAUD_DB_PATH")
        if self.db_path is None:
            self.db_path = Path(env_db) if env_db else (self.data_dir / "fraud_state.db")
        else:
            self.db_path = Path(self.db_path)

    @property
    def users_file(self) -> Path:
        assert self.data_dir is not None
        return self.data_dir / "users.json"

    @property
    def locations_file(self) -> Path:
        assert self.data_dir is not None
        return self.data_dir / "locations.json"

    @property
    def transactions_file(self) -> Path:
        assert self.data_dir is not None
        return self.data_dir / "transactions.csv"

    @property
    def mails_file(self) -> Path:
        assert self.data_dir is not None
        return self.data_dir / "mails.json"

    @property
    def sms_file(self) -> Path:
        assert self.data_dir is not None
        return self.data_dir / "sms.json"

    @property
    def audio_dir(self) -> Path:
        assert self.data_dir is not None
        return self.data_dir / "audio"
