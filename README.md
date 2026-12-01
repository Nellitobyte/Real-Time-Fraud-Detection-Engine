# Real-Time Fraud Detection Engine v2.1

Sistema avanzato di rilevamento e prevenzione frodi finanziarie in tempo reale, basato su architettura a **5 Pilastri**, **Pub/Sub partizionato**, **microservizio REST FastAPI**, **SQLite WAL**, **Machine Learning incrementale per categoria**, **Threat-Intel multicanale** ed **Explainable AI (SHAP)**.

---

## Architettura: I 5 Pilastri del Sistema

```mermaid
flowchart LR
    subgraph Access["Interfacce di Accesso (v2.1)"]
        BATCH["Batch CLI\nfraud_detector.py --all-datasets"] --> PYD["Pydantic v2 Schema\n(Alias flessibili)"]
        STREAM["Streaming Pub/Sub\nrun_streaming.py --data-dir"] --> PYD
        API["REST API FastAPI\nrun_api.py :8000"] --> PYD
        DASHIN["Dashboard 3D\nSimulatore 6 Scenari"] --> PYD
        PYD --> BROKER["PartitionedEventBroker\n(Hash su sender_iban)"]
    end

    subgraph Engine["FraudDetectionPipeline (src/fraud_engine)"]
        BROKER --> P1["1. NetworkX Temporal Graph\nAML Cycle, Fan-Out/In, Shared Mule"]
        BROKER --> P2["2. Uber H3 & Graduated Spatial\nAnchor Guard & ATM Burst"]
        BROKER --> P3["3. Per-Category Hybrid ML/DL\nRiver + IForest + Autoencoder"]
        BROKER --> P4["4. Comms Threat-Intel\nMail, SMS, Audio STT (72h)"]
        P1 & P2 & P3 & P4 --> P5["5. SHAP TreeExplainer &\nAdaptive Optimizer"]
    end

    subgraph Persistence["Storage & Output"]
        P5 --> WAL[("SQLite WAL Store\nfraud_state.db")]
        P5 --> ALERTS["alerts_topic\n(Real-Time Monitor)"]
        WAL --> DASH["Streamlit Dashboard\n(@st.fragment, PyDeck 3D, Export CSV/JSON)"]
        WAL --> REPORT["GET /v1/report\n(JSON / CSV)"]
    end
```

### 1. Graph AML Incrementale (`src/fraud_engine/graph.py`)
- Analisi topologica **online senza data leakage**: gli archi vengono ingeriti progressivamente nel tempo.
- Rilevamento immediato di **cicli di riciclaggio (`AML_CYCLE`)** ($A \to B \to C \to A$), attacchi **Fan-Out (`FAN_OUT`, $\ge 8$ destinatari)**, **Fan-In (`FAN_IN`, $\ge 8$ mittenti)** e **Shared Mule (`SHARED_MULE`)** verso IBAN esterni non censiti condivisi da $\ge 2$ utenti distinti, con calcolo PageRank.

### 2. Spatial Context, Geofencing Uber H3 & Graduazione ATM (`src/fraud_engine/spatial.py`)
- Indicizzazione esagonale gerarchica **Uber `H3`** (risoluzione 7, `k=2`) dei ping GPS storici per definire la zona abituale di ciascun utente.
- **Protezione dell'ancora fisica**: i bonifici non fisici (`transfer`) non spostano l'ultima posizione fisica confermata quando l'utente dispone di storico GPS.
- **Graduazione ATM (`spatial_severity`)**:
  - `FOREIGN_ATM_SINGLE`: primo prelievo ATM estero diurno in zona mai visitata con velocità plausibile (`spatial_score = 0.52`, `impossible_travel = False`) $\to$ **`MFA_REQUIRED`** se isolato, oppure promosso a **`BLOCK`** (`>= 0.85`) se preceduto da smishing/vishing.
  - `FOREIGN_ATM_BURST`: raffica ATM estera ($\ge 2$ prelievi in $< 60$ min, `0.92`) o prelievo estero notturno (`00:00–05:00`, `0.88`) $\to$ **`BLOCK`** (`impossible_travel = True`).
  - `IMPOSSIBLE_TRAVEL`: conflitto fisico certo (`> 850 km/h`, `0.95`) $\to$ **`BLOCK`**.

### 3. Hybrid Streaming ML & Deep Learning per Categoria (`src/fraud_engine/ml_engine.py`)
- Statistiche esponenziali incrementali (`river.stats.EWMean` / `EWVar`) indicizzate per chiave composita `(user_key, tx_category)` con **fallback automatico alla baseline aggregata `"__all__"`** quando la categoria ha $< 3$ osservazioni (piena retrocompatibilità con default `transaction_type="general"`).
- Esclusione dei pagamenti ricorrenti di affitto (`Rent payment` / `transaction_type="rent"`) dall'aggiornamento della baseline `transfer` e `"__all__"`.
- Scoring *prima* del *learn* (solo su eventi non sospetti) con `river.anomaly.HalfSpaceTrees`, `IsolationForest` e Autoencoder neurale (`MLPRegressor`, `6 -> 16 -> 4 -> 16 -> 6`).

### 4. Comms Threat-Intel Multicanale (`src/fraud_engine/comms.py`)
- Correlazione causale su finestra mobile di **72 ore** tra transazioni e comunicazioni sospette su **`mails.json`** (RFC-5322), **`sms.json`** e **`audio/*.mp3`**.
- **Hook opzionale di trascrizione semantica audio**:
  - Risoluzione trascrizioni in ordine di precedenza: sidecar `<file>.txt` (NFC/NFD-safe) $\to$ `audio/transcripts.json` $\to$ `audio/.transcripts_cache.json`.
  - Se abilitato (`FRAUD_ENABLE_AUDIO_STT=1` o `enable_stt=True` con extra opzionale `[audio]` / `faster-whisper`), trascrive in locale su CPU e persiste in `.transcripts_cache.json`.
  - Classificatore semantico `_score_vishing_transcript` (scarta chiamate benigne a `0.0`; assegna `lure_score >= 0.80` con estrazione IBAN e importi per *safe-account vishing*, *sextortion*, *authority coercion* e *credential vishing*), con fallback su metadati + fascia oraria (`0.68` notturno / `0.55` diurno) quando non è disponibile alcuna trascrizione.

### 5. Explainable AI (`SHAP`) & Adaptive Optimizer (`src/fraud_engine/xai.py`, `optimizer.py`, `pipeline.py`)
- Calcolo locale degli **Shapley values (`shap.TreeExplainer`)** combinato con i driver semantici di dominio (Grafo AML, Geofencing H3/ATM, Threat-Intel, Card-Testing *micro-probe $\to$ drain*, APP Scam verso IBAN non censito, rapporto spesa/stipendio).
- Ottimizzatore cost-sensitive (`mfa_threshold=0.45`, `block_threshold=0.72`) con tracking live di **Precision**, **Recall**, **F1-Score** e **Confusion Matrix**.

---

## Avvio Rapido (Locale)

```bash
# 1. Crea e attiva l'ambiente virtuale
python -m venv .venv
# Windows:
.\.venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate

# 2. Installa dipendenze runtime e package (inclusi tool dev)
pip install -r requirements.txt
pip install -e ".[dev]"

# (Opzionale) Abilita la trascrizione locale audio .mp3 con faster-whisper:
# pip install -e ".[audio]"
# Windows PowerShell: $env:FRAUD_ENABLE_AUDIO_STT = "1"
# Linux/macOS: export FRAUD_ENABLE_AUDIO_STT=1

# 3. (Opzionale) Rigenera il dataset sintetico base
python generate_test_data.py

# 4. Esegui analisi Batch (singolo dataset, cartella specifica o multi-dataset)
python fraud_detector.py
python fraud_detector.py --data-dir "data/Brave+New+World+-+train/Brave New World - train"
python fraud_detector.py --all-datasets

# 5. Esegui in Streaming Pub/Sub (con isolamento per dataset tramite --data-dir o inferenza automatica da --csv)
python run_streaming.py --once --delay 0.01
python run_streaming.py --data-dir "data/Brave+New+World+-+train/Brave New World - train" --once --delay 0

# 6. Avvia il Microservizio API REST FastAPI (porta 8000, Swagger UI su /docs)
python run_api.py --preload

# 7. Avvia la Dashboard 3D interattiva (porta 8501)
streamlit run dashboard.py
```

### Dashboard v2.1 Multi-Dataset (`dashboard.py`)
Apri `http://localhost:8501` nel browser. La dashboard offre:
- **Selettore `Dataset Attivo`** in sidebar alimentato da `discover_datasets()` (switch istantaneo tra dataset base e dataset terzi con isolamento per singolo `fraud_state.db`).
- **Simulatore Attacchi Live (6 scenari dataset-aware)** su utenti e timestamp reali del dataset attivo:
  1. *Impossible Travel (Residenza $\to$ Destinazione Remota)*
  2. *Money Laundering Ring ($A \to B \to C \to A$)*
  3. *Smurfing Fan-Out (8+ destinatari)*
  4. *Importo Estremo Notturno*
  5. *Card-Testing E-Commerce (Micro-Probe $\to$ Drain)*
  6. *APP Scam (Bonifico verso Mule IBAN non censito)*
- **Export Report Validazione (CSV / JSON)** nella tab *Analytics & Optimizer* tramite pulsanti `st.download_button`.

---

## Microservizio API REST (`FastAPI`)

Il servizio in `src/fraud_engine/api.py` espone una `FastAPI` thread-safe avviabile tramite `run_api.py`:

```bash
python run_api.py --data-dir data --host 0.0.0.0 --port 8000 --preload
```

- **Swagger UI**: `http://localhost:8000/docs`
- **ReDoc**: `http://localhost:8000/redoc`

| Metodo | Endpoint | Descrizione |
| :--- | :--- | :--- |
| `GET` | `/health` | Stato servizio, versione (`2.1.0`), `data_dir`, `db_path`, utenti registrati, stato ML/SHAP/Comms e decisioni in store |
| `POST` | `/v1/score` | Valuta un singolo `TransactionEvent`, persiste su SQLite WAL e restituisce `FraudDecision` |
| `POST` | `/v1/score/batch` | Accetta lista `[...]`, `{"events": [...]}` o `{"transactions": [...]}`, ordina cronologicamente per `timestamp` e restituisce `BatchScoreResponse` |
| `GET` | `/v1/metrics` | Metriche live di valutazione e soglie adattive sincronizzate con SQLite |
| `GET` | `/v1/report` | Report aggregato (`?format=json` oppure `?format=csv` allegato `fraud_report.csv` UTF-8 con 29 colonne, parametro `limit`) |

**Variabili d'ambiente principali:** `FRAUD_DATA_DIR`, `FRAUD_DB_PATH`, `FRAUD_ENABLE_AUDIO_STT` (`1/true`), `FRAUD_WHISPER_MODEL` (default `base`).

---

## Risultati di Validazione Multi-Dataset (v2.1)

Metriche verificate con `python tests/dry_run_test.py` e `pytest -v tests/test_training_datasets.py`:

| Dataset | Transazioni | APPROVE | MFA_REQUIRED | BLOCK | Precision | Recall | F1-Score |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Dataset Sintetico Base** (`data/`) | 233 | 220 | 2 | 11 | **1.000** | **1.000** | **1.000** |
| **Brave New World - train** | 522 | 510 | 2 | 10 | **1.000** | **1.000** | **1.000** |
| **Deus Ex - train** | 2017 | 1979 | 3 | 35 | **0.921** | **1.000** | **0.959** |

> **Nota sui dataset esterni:** le cartelle `data/*-train/`, gli archivi `data/*.zip` e i file `**/.transcripts_cache.json` sono esclusi dal repository tramite `.gitignore`. In locale vengono rilevati automaticamente se presenti; in CI, i relativi test eseguono automaticamente `pytest.skip`. Inoltre `python fraud_detector.py --all-datasets` calcola Precision/Recall/F1 sui CSV dotati di colonna `is_fraud` e mostra il riepilogo azioni (`APPROVE`/`MFA_REQUIRED`/`BLOCK`) su tutte le cartelle rilevate.

---

## Avvio con Docker

```bash
docker compose up --build
```

Il file `docker-compose.yml` orchestra **3 servizi** che condividono il volume persistente `./data:/app/data` (`FRAUD_DATA_DIR=/app/data`, `FRAUD_DB_PATH=/app/data/fraud_state.db`):
- **`fraud_engine`**: motore streaming Pub/Sub (`run_streaming.py --loop-wait --delay 0.05`)
- **`fraud_dashboard`**: dashboard interattiva Streamlit (`http://localhost:8501`)
- **`fraud_api`**: microservizio API REST FastAPI + Uvicorn (`http://localhost:8000`, Swagger UI `/docs`)

---

## Test & Qualità del Codice

```bash
# Linting statico
ruff check src tests fraud_detector.py run_streaming.py run_api.py dashboard.py generate_test_data.py

# Suite Pytest completa (Unit + E2E + API REST + ML per categoria + Spatial ATM + Audio Sidecar + Streaming)
pytest -v

# Dry-Run verification multi-dataset
python tests/dry_run_test.py

# Analisi batch completa su tutti i dataset presenti in data/
python fraud_detector.py --all-datasets
```

---

## Struttura del Progetto

```text
agente_frodi/
├── .github/workflows/ci.yml        # Pipeline CI (Ruff + Pytest + Smoke Test)
├── pyproject.toml                  # Configurazione package v2.1, extra [dev]/[audio], Ruff e Pytest
├── requirements.txt                # Dipendenze runtime Python 3.11-3.14
├── Dockerfile                      # Container multi-servizio non-root (porte 8501, 8000)
├── docker-compose.yml              # Orchestrazione fraud_engine + fraud_dashboard + fraud_api
├── src/fraud_engine/
│   ├── __init__.py                 # Metadati package (__version__ = "2.1.0")
│   ├── config.py                   # Configurazione, soglie e discovery multi-dataset
│   ├── schemas.py                  # Modelli Pydantic v2 con alias flessibili e normalizzazione NFC
│   ├── spatial.py                  # Haversine + Uber H3 Geofencing + Graduazione ATM
│   ├── graph.py                    # NetworkX Temporal AML Graph (Cycle, Fan-Out/In, Shared Mule)
│   ├── ml_engine.py                # River Streaming per categoria + IForest + Autoencoder MLP
│   ├── comms.py                    # Threat-Intel Mail (RFC-5322), SMS e Audio STT/Sidecar
│   ├── xai.py                      # SHAP TreeExplainer + driver semantici di dominio
│   ├── optimizer.py                # Soglie adattive e metriche live
│   ├── broker.py                   # PartitionedEventBroker (FIFO per utente)
│   ├── storage.py                  # Persistenza concorrente SQLite WAL
│   ├── pipeline.py                 # Pipeline unificata end-to-end a 5 Pilastri
│   └── api.py                      # Microservizio API REST FastAPI thread-safe
├── data/
│   ├── users.json                  # Profili utente con IBAN e biotag univoci
│   ├── locations.json              # Storico ping GPS per geofencing H3
│   └── transactions.csv            # Dataset transazioni con scenari di frode
├── tests/
│   ├── test_spatial.py
│   ├── test_graph.py
│   ├── test_ml_xai.py
│   ├── test_pipeline_e2e.py
│   ├── test_training_datasets.py   # Validazione multi-dataset (skip automatico in CI)
│   ├── test_api_and_upgrades.py    # Test FastAPI, ML per categoria, Spatial ATM, Audio STT, Streaming
│   ├── dry_run_test.py
│   └── inject_frauds.py
├── fraud_detector.py               # Entrypoint Batch CLI (--csv, --data-dir, --all-datasets)
├── run_streaming.py                # Entrypoint Streaming Pub/Sub (--data-dir, --csv auto-inference)
├── run_api.py                      # Entrypoint Microservizio REST API (FastAPI + Uvicorn)
├── generate_test_data.py           # Generatore dataset deterministico
├── dashboard.py                    # Dashboard Streamlit v2.1 (PyDeck 3D + Plotly + SHAP + Export)
└── GUIDA_DATI_CUSTOM_TERZI.md      # Guida pratica per dataset custom e cartelle multi-dataset
```
