#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Dockerfile for Enterprise Fraud Detection System
Containerizzazione del motore antifrode e dashboard Streamlit
"""

# === STAGE 1: Installazione Dipendenze ===
FROM python:3.11-slim

# Imposta variabili d'ambiente
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Imposta workspace
WORKDIR /app

# Installo dipendenze system (librerie per SQLite con supporto spatial)
RUN apt-get update && apt-get install -y --no-install-recommends \
    sqlite3 \
    libsqlite3-dev \
    && rm -rf /var/lib/apt/lists/*

# Installo dipendenze Python
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copia codice sorgente
COPY --chown=app:app . .

# Crea file dati e database iniziali
RUN mkdir -p /app/data && \
    echo '{"users": [], "transactions": [], "locations": []}' > /app/data/users.json && \
    echo '{}' > /app/data/live_dashboard_data.json && \
    python initialize_spatial_db.py 2>/dev/null || true

# Esporta porta per la dashboard
EXPOSE 8501

# Comando per avvio dashboard (default)
CMD ["streamlit", "run", "dashboard.py", "--server.port=8501", "--server.address=0.0.0.0"]