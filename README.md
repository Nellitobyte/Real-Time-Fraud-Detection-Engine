# Enterprise Fraud Detection System (EFDS)

Sistema Avanzato di Rilevamento e Prevenzione Frodi Finanziarie

Un sistema integrato che combina quattro pilastri fondamentali per il rilevamento di frodi in tempo reale: transazioni bancarie, riciclaggio, ingegneria sociale e deepfake, con geolocalizzazione spaziale e analisi di grafi per identificare network criminali.

---

## 📊 ARCHITETTURA: I 4 PILLASTRI DEL SISTEMA

### 1️⃣ Graph Centrality (Rilevamento Money Laundering)
Analizza network di transazioni per identificare schemi di riciclaggio:
- **Pattern circolari** (A→B→C→A) = sospetto riciclaggio
- **Fan-out attacks** (una sorgente → molti destinatari) = attacco coordinato
- **Hub ad alta vulnerabilità** = punti critici della rete
- Centrality score integrato nel Risk Engine

### 2️⃣ Spatial Context (Geofencing Dinamico)
Utilizza dati geospaziali per rilevare comportamenti anomali:
- **Impossible travel** (viaggi fisicamente impossibili)
- **Geofencing dinamico** basato su biotag e comportamento utente
- Calcolo distanze Haversine tra ubicazioni
- Integrazione SQLite Spatialite per query geo-spatiali

### 3️⃣ Deep Learning & ML (Anomalie Latenti)
Modelli avanzati per rilevare frodi nascoste:
- **Isolation Forest**: Rilevamento anomalie insulari
- **Autoencoder**: Compressione e ricostruzione per frodi latenti
- Feature engineering dinamico
- Scoring continuo in streaming

### 4️⃣ Explainable AI (XAI) (Motore di Spiegabilità)
Genera spiegazioni human-readable per ogni alert:
- Analisi impatto feature su decisione anomalia
- Z-Score e deviation percentuale
- Trasparenza nelle decisioni di blocco
- Riduzione falsi positivi con spiegazioni chiare

---

## 🚀 COME AVVIARE IL PROGETTO

### Metodo 1: Avvio Locale (Python + Streamlit)

#### Passo 1: Installa le dipendenze
```bash
# Crea ambiente virtuale
python -m venv .venv

# Attiva ambiente (Windows)
.\.venv\Scripts\activate

# Oppure (Linux/Mac)
source .venv/bin/activate

# Installa librerie
pip install -r requirements.txt
```

#### Passo 2: Inizializza database spaziale
```bash
python initialize_spatial_db.py
```

#### Passo 3: Avvia il motore streaming
```bash
# In un terminale separato
python run_streaming.py
```

#### Passo 4: Avvia la dashboard
```bash
# In un altro terminale
streamlit run dashboard.py
```

#### Passo 5: Apri dashboard
Apri http://localhost:8501 nel browser

---

### Metodo 2: Avvio con Docker (Consigliato per Produzione)

#### Passo 1: Assicurati di avere Docker e Docker Compose installati

#### Passo 2: Avvia il sistema completo
```bash
# Avvia tutti i servizi (motore + dashboard)
docker-compose up --build

# Oppure in background
docker-compose up -d --build
```

#### Passo 3: Accedi alla dashboard
Apri http://localhost:8501

#### Passo 4: Ferma il sistema
```bash
docker-compose down
```

#### Opzioni Avanzate
```bash
# Avvio con persistenza dati
docker-compose up -d --build -v

# Rimuovi container ma mantieni volumi
docker-compose down -v

# Log in tempo reale
docker-compose logs -f
```

---

## 🧪 TESTARE IL SISTEMA: Simulazione Frodi in Tempo Reale

Il sistema include uno strumento per testare le capacità antifrode:

### Come simulare frodi:

```bash
# Esegui script di iniezione frodi
python tests/inject_frauds.py
```

### Cosa succede dopo l'iniezione:

1. Lo script genera transazioni fraudolente (money laundering, impossible travel, ecc.)
2. I dati vengono inviati al motore streaming (`run_streaming.py`)
3. Il rilevamento analizza transazioni in tempo reale
4. La dashboard mostra:
   - Alert in rosso per transazioni bloccate
   - Score di rischio per ogni transazione
   - Grafico geospaziale con ubicazioni sospette
   - Network analysis di pattern riciclaggio

### Cosa osservare sulla dashboard:

- 🔴 **Alert Activity**: Transazioni in tempo reale con flag di frode
- 📍 **Geo Map**: Punti rossi su ubicazioni anomale
- 📊 **Risk Distribution**: Istogramma distribuzione risk_score
- 🌐 **Network Graph**: Connessioni sospette tra IBAN
- 📈 **Metrics**: Precision, Recall, F1-Score del sistema

---

## 📁 STRUTTURA DEI FILE

```
agente_frodi/
├── requirements.txt          # Dipendenze Python
├── Dockerfile                # Containerizzazione
├── docker-compose.yml        # Orchestrazione servizi
├── README.md                 # Questa documentazione
├── dashboard.py              # Streamlit dashboard
├── run_streaming.py         # Motore di streaming
├── fraud_detector.py         # Motore rilevamento frodi
├── spatial_engine.py         # Geolocalizzazione
├── graph_analyzer.py         # Analisi network
├── dl_engine.py              # Deep Learning (Autoencoder)
├── xai_engine.py             # Explainable AI
├── decision_optimizer.py     # Ottimizzazione soglie
├── message_broker.py         # Queue transazioni
├── data/
│   ├── transactions.csv      # Dataset transazioni
│   ├── users.json            # Database utenti
│   ├── locations.json        # Database ubicazioni
│   └── live_dashboard_data.json  # Dati in tempo reale
└── tests/
    ├── inject_frauds.py      # Simulatore frodi
    └── dry_run_test.py       # Test base
```

---

## ⚙️ CONFIGURAZIONE

### Variabili d'Ambiente (opzionale)

Puoi creare un file `.env` per personalizzare il comportamento:

```bash
PYTHONPATH=/app
STREAMLIT_SERVER_PORT=8501
STREAMLIT_SERVER_ADDRESS=0.0.0.0
```

### Soglie Rischio (decision_optimizer.py)

Il sistema adatta dinamicamente le soglie per bilanciare:
- Falsi Positivi (FP_COST = 10)
- Falsi Negativi (FN_COST = 1)

**Default thresholds:**
- **BLOCK**: risk_score ≥ 0.85
- **MFA_REQUIRED**: risk_score ≥ 0.65
- **ALLOW**: risk_score < 0.65

---

## 🔒 SICUREZZA E BEST PRACTICES

- Utilizza `docker-compose up` per isolamento dei servizi
- I volumi `./data` persistono tra riavvii
- La porta 8501 è protetta dallo stack completo
- Monitora i log con `docker-compose logs -f`

---

## 📞 SUPPORTO

Per problemi o domande, controlla:
- Lo `stato_progetto.md` per il tracking del development
- I commenti nel codice sorgente per dettagli implementativi