#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Entrypoint REST API (FastAPI + Uvicorn) per il Real-Time Fraud Detection Engine v2.1."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

import uvicorn  # noqa: E402

from fraud_engine.api import create_app  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Avvia il microservizio REST API FastAPI per il Fraud Detection Engine v2.1."
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Cartella dataset contenente users.json, locations.json, transactions.csv",
    )
    parser.add_argument(
        "--db-path",
        type=Path,
        default=None,
        help="Percorso esplicito del database SQLite di stato",
    )
    parser.add_argument(
        "--host",
        type=str,
        default="0.0.0.0",
        help="Indirizzo di bind HTTP (default: 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Porta HTTP di ascolto (default: 8000)",
    )
    parser.add_argument(
        "--preload",
        action="store_true",
        help="Precarica e processa transactions.csv all'avvio del servizio",
    )
    args = parser.parse_args()

    app = create_app(
        data_dir=args.data_dir,
        db_path=args.db_path,
        preload_csv=args.preload,
    )
    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
