# 🚀 Guida: Come usare il sistema con un Dataset Custom

Questa guida spiega come alimentare il "Real-Time Fraud Detection Engine" con i tuoi dati reali per testare il rilevamento delle frodi, l'Impossible Travel e l'Intelligenza Artificiale (XAI) sul tuo specifico caso d'uso.

## Step 1: Clonare e Preparare l'Ambiente
Se non lo hai già fatto, scarica il progetto e installa le dipendenze necessarie:

1. Apri il terminale e clona il repository:
   git clone https://github.com/Nellitobyte/Real-Time-Fraud-Detection-Engine.git
2. Entra nella cartella:
   cd Real-Time-Fraud-Detection-Engine
3. Installa le librerie:
   pip install -r requirements.txt

## Step 2: Il "Data Contract" (Formattare il CSV)
Il motore di streaming si aspetta che i dati in ingresso abbiano una struttura specifica.
Prendi il tuo set di dati e salvalo come file CSV nel percorso esatto: `data/transactions.csv`.

Affinché il sistema riesca a leggerlo senza errori, il CSV deve contenere queste 8 colonne (l'ordine non è importante, ma i nomi sì):

- `transaction_id`: Identificativo univoco (es. TX-10029)
- `sender`: Nome, ID o IBAN di chi invia il denaro
- `recipient`: Nome, ID o IBAN di chi riceve il denaro
- `amount`: L'importo della transazione (numerico, es. 250.50)
- `timestamp`: Data e ora in formato ISO (es. 2026-05-15T14:30:00)
- `lat`: Latitudine geografica da cui parte la transazione (es. 45.4642)
- `lng`: Longitudine geografica da cui parte la transazione (es. 9.1900)
- `city`: Città di origine (es. Milano)

*Nota di resilienza: Il sistema è progettato per tollerare piccole variazioni nelle intestazioni (es. `Amount` con la maiuscola verrà letto correttamente).*

## Step 3: Calibrare le Soglie (Opzionale)
Il sistema è attualmente calibrato per far scattare allarmi su pattern specifici (es. transazioni superiori a 5.000€ o "Impossible Travel" sopra gli 800 km/h).
Se i tuoi dati gestiscono micro-transazioni o importi milionari, dovrai adattare le soglie:

1. Apri il file `run_streaming.py`.
2. Cerca la sezione in cui viene calcolato il `risk_score` (probabilmente nella funzione di validazione/check).
3. Modifica i valori "Hard-Coded":
   - Cambia la soglia di importo (es. da `amount > 5000.0` a `amount > 100.0`).
   - Cambia la velocità per l'Impossible Travel se necessario.

## Step 4: Accendere i Motori
Ora che il file `data/transactions.csv` contiene i tuoi dati, sei pronto per lo streaming.
Apri due terminali separati nella root del progetto:

**Terminale 1 (Dashboard UI):**
```bash
streamlit run dashboard.py