"""
Script per generare dataset simulato di transazioni con frodi inserite.
Include casi specifici per Impossible Travel e Importi Estremi.
"""

import csv
import random
import uuid
import os
from datetime import datetime, timedelta

# Configurazione
CITTÀ = {
    'Milano': (45.46, 9.19),
    'Roma': (41.90, 12.49),
    'Torino': (45.07, 7.69),
    'Napoli': (40.85, 14.25)
}

# Coordinate New York per frode impossible travel
NEW_YORK = (40.71, -74.00)

# Liste nomi fittizi
NOMI_SENDER = [
    'MarioRossi', 'GiuliaBianchi', 'LucaFerrari', 'AnnaRomano',
    'FrancescoGalli', 'SofiaRizzo', 'MarcoColombo', 'ElenaGreco',
    'AndreaBruno', 'ValentinaLuca', 'SimoneDei', 'GiuliaSoli',
    'AntonioMori', 'LauraPoli', 'RobertoNeri', 'PaoloRicci'
]

NOMI_RECIPIENT = [
    'MariaGallo', 'PieroBianco', 'ClaraNero', 'LorenzoVerde',
    'SaraRosso', 'PaoloGiallo', 'GiovannaBlu', 'MarcoViola',
    'AnnaVerde', 'LucaRosa', 'ElenaGiallo', 'SofiaBlu',
    'RobertoRossi', 'GiuliaVerde'
]

OUTPUT_FILE = 'data/transactions.csv'

def genera_timestamp(base_time, offset_minutes):
    """Genera timestamp sequenziale"""
    return (base_time + timedelta(minutes=offset_minutes)).strftime('%Y-%m-%dT%H:%M:%SZ')

def genera_transazioni_normali(count, base_time):
    """Genera transazioni normali"""
    transazioni = []
    
    for i in range(count):
        # Select random city with coordinates
        city = random.choice(list(CITTÀ.keys()))
        lat, lng = CITTÀ[city]
        
        # Select random sender and recipient
        sender = random.choice(NOMI_SENDER)
        recipient = random.choice(NOMI_RECIPIENT)
        
        # Amount between 10.0 and 500.0
        amount = round(random.uniform(10.0, 500.0), 2)
        
        # Sequential timestamp
        offset = i * 5  # 5 minuti tra ogni transazione
        timestamp = genera_timestamp(base_time, offset)
        
        transazioni.append({
            'transaction_id': str(uuid.uuid4())[:8],
            'sender': sender,
            'recipient': recipient,
            'amount': amount,
            'timestamp': timestamp,
            'lat': lat,
            'lng': lng,
            'city': city
        })
    
    return transazioni

def inserisci_frodi(transazioni):
    """Inserisce le frodi specifiche nel dataset per testing
    
    Frodi da generare:
    1. Importo Estremo (> 5000)
    2. Impossible Travel (stesso utente, Milano -> New York in 10 min)
    3. Combinazioni: High Amount + Impossible Travel
    4. Micro-transazioni cluster (money laundering ring)
    """
    frode_id = 1
    
    # --- Frode 1: Importo Estremo (FRA-001) ---
    # Inserita dopo 50 transazioni normali
    tx_idx = 50
    transazioni[tx_idx].update({
        'amount': 15500.00,  # > 5000.0 threshold
        'city': 'Milano',
        'recipient': 'MariaGallo'
    })
    transazioni[tx_idx]['transaction_id'] = f'fra-{frode_id:03d}'
    print(f"  - Inserita FRA-{frode_id:03d}: Importo estremo 15500.00 EUR")
    frode_id += 1
    
    # --- Frode 2: Impossible Travel - Prima transazione (FRA-002) ---
    # Stesso sender 'MarioRossi' a Milano
    tx_idx = 55
    base_time_idx = datetime(2026, 5, 15, 8, 0, 0) + timedelta(minutes=tx_idx * 5)
    base_timestamp = base_time_idx.strftime('%Y-%m-%dT%H:%M:%SZ')
    
    transazioni[tx_idx].update({
        'sender': 'MarioRossi',
        'city': 'Milano',
        'lat': 45.46,
        'lng': 9.19,
        'timestamp': base_timestamp,
        'amount': 250.00,
        'recipient': 'RobertoRossi'
    })
    transazioni[tx_idx]['transaction_id'] = f'fra-{frode_id:03d}'
    print(f"  - Inserita FRA-{frode_id:03d}: MarioRossi a Milano ({base_timestamp})")
    frode_id += 1
    
    # --- Frode 3: Impossible Travel - Seconda transazione (FRA-003) ---
    # 10 minuti dopo nella NEW YORK (velocità > 800 km/h)
    tx_idx = 56
    next_timestamp = datetime(2026, 5, 15, 8, 10, 0).strftime('%Y-%m-%dT%H:%M:%SZ')
    
    transazioni[tx_idx].update({
        'sender': 'MarioRossi',  # STESSO USER
        'city': 'New York',
        'lat': 40.71,
        'lng': -74.00,
        'timestamp': next_timestamp,
        'amount': 750.00,
        'recipient': 'SaraRosso'
    })
    transazioni[tx_idx]['transaction_id'] = f'fra-{frode_id:03d}'
    print(f"  - Inserita FRA-{frode_id:03d}: MarioRossi a New York ({next_timestamp})")
    print(f"     -> Impossible Travel! Distanza ~8800 km in 10 min = {8800/ (10/60*60):.1f} km/h")
    frode_id += 1
    
    # --- Frode 4: Combinazione Importo Estremo + Impossible Travel (FRA-004) ---
    # 12 minuti dopo, stesso sender, New York, importo > 5000
    tx_idx = 57
    combined_timestamp = datetime(2026, 5, 15, 8, 12, 0).strftime('%Y-%m-%dT%H:%M:%SZ')
    
    transazioni[tx_idx].update({
        'sender': 'MarioRossi',  # STESSO USER
        'city': 'New York',
        'lat': 40.71,
        'lng': -74.00,
        'timestamp': combined_timestamp,
        'amount': 8500.00,  # > 5000 AND impossible travel
        'recipient': 'PieroBianco'
    })
    transazioni[tx_idx]['transaction_id'] = f'fra-{frode_id:03d}'
    print(f"  - Inserita FRA-{frode_id:03d}: MarioRossi New York + Importo estremo 8500.00 EUR")
    print(f"     -> Double penalty: Impossible Travel + Importo Estremo")
    frode_id += 1
    
    # --- Frode 5-8: Micro-transazioni cluster (MariaGallo) ---
    # Money laundering ring
    target_recipient = 'MariaGallo'
    for i in range(tx_idx + 1, min(tx_idx + 8, len(transazioni))):
        if i < len(transazioni):
            transazioni[i].update({
                'recipient': target_recipient,
                'amount': round(random.uniform(0.01, 10.0), 2),
                'city': random.choice(list(CITTÀ.keys())),
                'transaction_id': f'fra-{frode_id:03d}'
            })
            frode_id += 1
            print(f"  - Inserita FRA-{frode_id-1:03d}: Micro-transazione verso {target_recipient}")
    
    # --- Frode 9-10: Importi estremi aggiuntivi ---
    for i in range(80, 95):
        if i < len(transazioni):
            transazioni[i].update({
                'amount': round(random.uniform(6000.0, 12000.0), 2),
                'transaction_id': f'fra-{frode_id:03d}'
            })
            frode_id += 1
            print(f"  - Inserita FRA-{frode_id-1:03d}: Importo estremo {transazioni[i]['amount']:.2f} EUR")
    
    return transazioni, frode_id - 1  # Restituisci anche il numero di frodi

def main():
    # Assicurati che la cartella data esista
    os.makedirs(os.path.dirname(OUTPUT_FILE), exist_ok=True)
    
    # Timestamp di base
    base_time = datetime(2026, 5, 15, 8, 0, 0)
    
    # Genera 150 transazioni normali
    transazioni = genera_transazioni_normali(150, base_time)
    
    # Inserisci frodi
    transazioni, count_frodi = inserisci_frodi(transazioni)
    
    # Scrivi CSV con encoding utf-8-sig
    columns = ['transaction_id', 'sender', 'recipient', 'amount', 'timestamp', 'lat', 'lng', 'city']
    
    with open(OUTPUT_FILE, 'w', newline='', encoding='utf-8-sig') as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        writer.writerows(transazioni)
    
    num_righe = len(transazioni) + 1  # +1 per header
    print(f"\n[OK] Dataset generato: {OUTPUT_FILE} con {num_righe} righe")
    print(f"  - {count_frodi} transazioni fraudolenti inserite")
    print(f"  - Frodi: Importo Estremo, Impossible Travel, Combinazioni, Money Laundering")

if __name__ == '__main__':
    main()
