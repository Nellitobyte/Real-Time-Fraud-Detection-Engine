# Guida: Come usare il sistema con un Dataset Custom (v2.1)

Questa guida spiega come alimentare il **Real-Time Fraud Detection Engine v2.1** con un tuo file CSV o un'intera cartella multi-dataset per testare i **5 Pilastri** (Graph AML, Uber H3 & Graduated Spatial ATM, ML/DL per categoria, Threat-Intel su Mail/SMS/Audio, SHAP XAI) e il **microservizio REST FastAPI**.

---

## Step 1: Preparare l'Ambiente

```bash
git clone https://github.com/Nellitobyte/Real-Time-Fraud-Detection-Engine.git
cd Real-Time-Fraud-Detection-Engine
python -m venv .venv
# Windows: .\.venv\Scripts\activate | Linux/Mac: source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

### (Opzionale) Trascrizione locale Audio `.mp3`
Se il tuo dataset include registrazioni vocali in `audio/*.mp3` prive di trascrizioni testuali sidecar, puoi installare l'extra opzionale `[audio]` (`faster-whisper`) e abilitare lo STT locale:

```bash
pip install -e ".[audio]"
# Windows PowerShell:
$env:FRAUD_ENABLE_AUDIO_STT = "1"
# Linux/macOS:
export FRAUD_ENABLE_AUDIO_STT=1
```

Le trascrizioni generate vengono salvate automaticamente in `audio/.transcripts_cache.json` (già ignorato in `.gitignore`).

---

## Step 2: Il "Data Contract" — CSV & Cartella Multi-Dataset

### A. Schema CSV (`TransactionEvent`)
Salva il tuo dataset come `data/transactions.csv` (oppure passalo tramite `--csv` o dentro una cartella `--data-dir`).
Grazie agli schemi **Pydantic v2** (`src/fraud_engine/schemas.py`) con `AliasChoices` e normalizzazione Unicode NFC, il motore accetta automaticamente le varianti più comuni dei nomi colonna:

| Campo canonico | Alias supportati automaticamente | Obbligatorio | Esempio |
| :--- | :--- | :---: | :--- |
| `transaction_id` | `TransactionID`, `id`, `\ufefftransaction_id` | Sì | `TX-10029` |
| `amount` | `Amount` | Sì | `250.50` |
| `timestamp` | `Timestamp`, `time`, `Time` | Sì | `2026-05-15T14:30:00Z` |
| `sender` | `Sender`, `sender_id`, `from_user` | No | `Mario Rossi` |
| `recipient` | `Recipient`, `recipient_id`, `to_user` | No | `Store Milano` |
| `sender_iban` | `from_iban` | No | `IT60X0542811101000000123456` |
| `recipient_iban` | `to_iban` | No | `DE89370400440532013000` |
| `latitude` | `lat`, `Lat` | No | `45.4642` |
| `longitude` | `lng`, `lon`, `Lng` | No | `9.1900` |
| `city` | `City`, `location` | No | `Milano` |
| `transaction_type` | `category` (`in-person`, `in-person payment`, `withdrawal`, `e-commerce`, `transfer`, `rent`) | No | `e-commerce` |
| `payment_method` | — | No | `card` |
| `description` | `Description`, `memo`, `notes` | No | `Monthly Rent payment` |
| `balance_after` | `balance` | No | `1840.20` |
| `is_fraud_ground_truth` | `is_fraud` (`True`/`False`/`1`/`0`) | No | `False` |
| `fraud_scenario` | — | No | `impossible_travel` |

> **Nota sugli utenti non censiti:** se gli utenti presenti nel tuo CSV non compaiono in `users.json`, la pipeline crea automaticamente un profilo comportamentale dinamico e apprende le abitudini per categoria (`(user_key, tx_category)` con fallback alla baseline globale se $< 3$ osservazioni) senza bloccare le transazioni legittime.

### B. Struttura Cartella Multi-Dataset (`data/<nome_dataset>/`)
Per sfruttare l'auto-discovery (`discover_datasets()`) e tutti i 5 Pilastri su dataset strutturati di terze parti, organizza una sottocartella in `data/` così:

```text
data/MioDataset/
├── users.json                 # Profili utente (user_id, first_name, last_name, salary, iban, biotag, residence, description)
├── locations.json             # (Opzionale) Ping GPS storici (biotag, timestamp, lat, lng, city) per geofencing H3
├── transactions.csv           # Transazioni conformi al Data Contract sopra
├── mails.json                 # (Opzionale - Pilastro 4) Email in formato RFC-5322
├── sms.json                   # (Opzionale - Pilastro 4) Messaggi SMS/conversazioni
└── audio/                     # (Opzionale - Pilastro 4) Chiamate YYYYMMDD_HHMMSS-<nome_utente>.mp3
    ├── <file>.txt             # Sidecar testuale prioritario per singolo audio
    ├── transcripts.json       # Mappa curata {filename: transcript}
    └── .transcripts_cache.json # Cache STT generata da faster-whisper
```

- **Auto-arricchimento profili:** `UserProfile` stima automaticamente `vulnerability_score` dalla `description` multilingua (IT/EN/DE/FR) e collega automaticamente i `biotag` presenti in `locations.json` anche quando non esplicitati in `users.json`.
- **Threat-Intel Audio senza `faster-whisper`:** se fornisci `<file>.txt` o `audio/transcripts.json`, il classificatore semantico vishing/safe-account/sextortion funziona immediatamente senza installare modelli STT; in assenza di trascrizioni, entra in funzione il fallback deterministico basato su metadati e fascia oraria (`0.68` notturno / `0.55` diurno).

---

## Step 3: Esecuzione su Dataset Custom (4 Modalità)

### 1. Analisi Batch CLI
```bash
# Solo CSV standalone
python fraud_detector.py --csv percorso/tuo_dataset.csv

# Intera cartella multi-dataset (con users.json, locations.json, comms)
python fraud_detector.py --data-dir "data/MioDataset"

# Esegui tutti i dataset scoperti automaticamente sotto data/
python fraud_detector.py --all-datasets
```

### 2. Streaming Pub/Sub con Stato Isolato
```bash
# Modalità one-shot su cartella dataset: salva lo stato in data/MioDataset/fraud_state.db
python run_streaming.py --data-dir "data/MioDataset" --once --delay 0

# Modalità watch continua su nuovo traffico in coda al CSV
python run_streaming.py --data-dir "data/MioDataset" --loop-wait --delay 0.05
```

> **Inferenza automatica `--csv`:** se passi `--csv "data/MioDataset/transactions.csv"` e nella stessa cartella esiste `users.json`, `run_streaming.py` deduce automaticamente `data_dir = csv_path.parent` e isola il database in `data/MioDataset/fraud_state.db`.

### 3. Microservizio API REST (`FastAPI`)
```bash
# Avvia l'API precaricando il dataset custom (Swagger UI su http://localhost:8000/docs)
python run_api.py --data-dir "data/MioDataset" --preload --host 0.0.0.0 --port 8000
```

Endpoint principali disponibili:
- `GET /health` — stato motore, utenti caricati, decisioni persistite
- `POST /v1/score` — scoring singolo in tempo reale (`TransactionEvent` $\to$ `FraudDecision`)
- `POST /v1/score/batch` — scoring cronologico su `{"events": [...]}`, `{"transactions": [...]}` o lista `[...]`
- `GET /v1/metrics` — metriche aggregate live
- `GET /v1/report?format=json` oppure `?format=csv` — report completo scaricabile (`fraud_report.csv` UTF-8)

### 4. Dashboard 3D Interattiva (`Streamlit`)
```bash
streamlit run dashboard.py
```
1. Apri `http://localhost:8501` e seleziona il tuo dataset dal menu **`Dataset Attivo`** nella sidebar.
2. Usa il **Simulatore Attacchi Live** (6 scenari adattati automaticamente agli utenti e ai timestamp del dataset selezionato, inclusi *Card-Testing E-Commerce* e *APP Scam*).
3. Nella tab **Analytics & Optimizer**, usa **`Scarica Report Validazione (CSV)`** o **`Scarica Report Validazione (JSON)`** per esportare l'audit completo delle decisioni.

---

## Step 4: Verifica, Docker & Metriche di Riferimento (v2.1)

Puoi avviare l'intero stack (motore streaming `fraud_engine`, dashboard `fraud_dashboard` su `:8501` e microservizio REST `fraud_api` su `:8000`) con Docker:

```bash
docker compose up --build
```

Per verificare la qualità del codice e i risultati su tutti i dataset configurati in locale:

```bash
# Linting statico
ruff check src tests fraud_detector.py run_streaming.py run_api.py dashboard.py generate_test_data.py

# Suite Pytest completa
pytest -v

# Validazione multi-dataset end-to-end
python tests/dry_run_test.py
```

### Benchmark di Validazione (v2.1)

| Dataset | Transazioni | APPROVE | MFA_REQUIRED | BLOCK | Precision | Recall | F1-Score |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Dataset Sintetico Base** (`data/`) | 233 | 220 | 2 | 11 | **1.000** | **1.000** | **1.000** |
| **Brave New World - train** | 522 | 510 | 2 | 10 | **1.000** | **1.000** | **1.000** |
| **Deus Ex - train** | 2017 | 1979 | 3 | 35 | **0.921** | **1.000** | **0.959** |
