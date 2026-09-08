#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Inject Frauds - Money Laundering Ring con IBAN REALI
Ciclo: Alain -> Karl-Hermann -> Tracy -> Alain
"""

import sys
import csv
import json
import os
from datetime import datetime, timedelta

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8')

def load_users():
    """Carica users.json ed estrae gli utenti target."""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    root_dir = os.path.dirname(script_dir)
    users_path = os.path.join(root_dir, 'data', 'users.json')
    if not os.path.exists(users_path):
        for candidate in [os.path.join(root_dir, 'users.json'), 'data/users.json', 'users.json']:
            if os.path.exists(candidate):
                users_path = candidate
                break
    
    with open(users_path, 'r', encoding='utf-8') as f:
        users_data = json.load(f)
    
    alain = None
    karl = None
    tracy = None
    
    for user in users_data:
        fname = user.get('first_name', '').lower()
        lname = user.get('last_name', '').lower()
        
        if fname == 'alain' and lname == 'regnier':
            alain = user
        elif fname == 'karl-hermann' and lname == 'girschner':
            karl = user
        elif fname == 'tracy' and lname == 'birch':
            tracy = user
    
    return alain, karl, tracy

def generate_mlring_transactions(users_alain, users_karl, users_tracy, start_date: datetime, transaction_ids: list = None, transaction_id_prefix: str = 'b2b'):
    """
    Genera ciclo money laundering con IBAN REALI.
    
    Ciclo:
    - Transazione 1: Alain -> Karl-Hermann (4000€)
    - Transazione 2: Karl-Hermann -> Tracy (3950€)
    - Transazione 3: Tracy -> Alain (3900€)
    
    Tutti gli utenti usano coordinate IDENTICHE (Milan) per evitare Impossible travel!
    """
    transactions = []
    
    if not all([users_alain, users_karl, users_tracy]):
        raise ValueError("Uno o più utenti non trovati in users.json")
    
    if transaction_ids is None or len(transaction_ids) < 3:
        transaction_ids = ['bf901d50', 'd346ced9', 'cc4a1428']
    
    # Coordinate fisse identiche per tutti (Milano)
    BASE_LAT = 45.4642
    BASE_LNG = 9.1900
    tx_counter = 0
    
    # Transazione 1: Alain -> Karl-Hermann (4000€)
    tx_counter += 1
    transactions.append({
        'transaction_id': transaction_ids[0],
        'sender_id': f"Regnier-{users_alain['first_name'][0].upper()}{users_alain['first_name'][1:].lower()}-{users_alain['job'][:3].upper()}-{users_alain['birth_year']}",
        'recipient_id': f"Girschner-{users_karl['first_name'][0].upper()}{users_karl['first_name'][1:].lower()}-{users_karl['job'][:3].upper()}-{users_karl['birth_year']}",
        'transaction_type': 'transfer',
        'amount': 4000.00,
        'location': 'Milan',
        'payment_method': 'debit_card',
        'sender_iban': users_alain['iban'],
        'recipient_iban': users_karl['iban'],
        'balance_after': 6000.00,
        'description': f'FRODE: Money laundering ring - Alain Regnier -> Karl-Hermann Girschner',
        'timestamp': (start_date + timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'vulnerability_score': 0.20,
        'notes': 'FRODE: Money laundering ring - A->B',
        'category': 'transfer',
        'is_new_city': False,
        'latitude': BASE_LAT,
        'longitude': BASE_LNG,
        'city': 'Milan'
    })
    
    # Transazione 2: Karl-Hermann -> Tracy (3950€)
    tx_counter += 1
    transactions.append({
        'transaction_id': transaction_ids[1],
        'sender_id': f"Girschner-{users_karl['first_name'][0].upper()}{users_karl['first_name'][1:].lower()}-{users_karl['job'][:3].upper()}-{users_karl['birth_year']}",
        'recipient_id': f"Birch-{users_tracy['first_name'][0].upper()}{users_tracy['first_name'][1:].lower()}-{users_tracy['job'][:3].upper()}-{users_tracy['birth_year']}",
        'transaction_type': 'transfer',
        'amount': 3950.00,
        'location': 'Milan',
        'payment_method': 'debit_card',
        'sender_iban': users_karl['iban'],
        'recipient_iban': users_tracy['iban'],
        'balance_after': 10885.85,
        'description': f'FRODE: Money laundering ring - Karl-Hermann Girschner -> Tracy Birch',
        'timestamp': (start_date + timedelta(hours=1, minutes=5)).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'vulnerability_score': 0.25,
        'notes': 'FRODE: Money laundering ring - B->C',
        'category': 'transfer',
        'is_new_city': False,
        'latitude': BASE_LAT,
        'longitude': BASE_LNG,
        'city': 'Milan'
    })
    
    # Transazione 3: Tracy -> Alain (3900€) - CICLO CHIUSO!
    tx_counter += 1
    transactions.append({
        'transaction_id': transaction_ids[2],
        'sender_id': f"Birch-{users_tracy['first_name'][0].upper()}{users_tracy['first_name'][1:].lower()}-{users_tracy['job'][:3].upper()}-{users_tracy['birth_year']}",
        'recipient_id': f"Regnier-{users_alain['first_name'][0].upper()}{users_alain['first_name'][1:].lower()}-{users_alain['job'][:3].upper()}-{users_alain['birth_year']}",
        'transaction_type': 'transfer',
        'amount': 3900.00,
        'location': 'Milan',
        'payment_method': 'debit_card',
        'sender_iban': users_tracy['iban'],
        'recipient_iban': users_alain['iban'],
        'balance_after': 7985.85,
        'description': f'FRODE: Money laundering ring - Tracy Birch -> Alain Regnier (CYCLE CLOSED)',
        'timestamp': (start_date + timedelta(hours=1, minutes=10)).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'vulnerability_score': 0.22,
        'notes': 'FRODE: Money laundering ring - C->A (CYCLE CLOSED)',
        'category': 'transfer',
        'is_new_city': False,
        'latitude': BASE_LAT,
        'longitude': BASE_LNG,
        'city': 'Milan'
    })
    
    return transactions

def append_transactions_to_csv(transactions: list, csv_file: str = None):
    """Append transazioni al CSV."""
    if csv_file is None:
        script_dir = os.path.dirname(os.path.abspath(__file__))
        root_dir = os.path.dirname(script_dir)
        candidates = [
            os.path.join(root_dir, 'data', 'transactions.csv'),
            os.path.join(root_dir, 'transactions.csv'),
            'data/transactions.csv',
            'transactions.csv'
        ]
        for cand in candidates:
            if os.path.exists(cand):
                csv_file = cand
                break
        if csv_file is None:
            csv_file = os.path.join(root_dir, 'data', 'transactions.csv')

    # Leggi header esistente se presente
    existing_fieldnames = None
    existing_tx_ids = set()
    if os.path.exists(csv_file):
        with open(csv_file, 'r', encoding='utf-8-sig', errors='replace') as f:
            reader = csv.reader(f)
            header = next(reader, None)
            if header:
                existing_fieldnames = [col.strip() for col in header]
            for row in reader:
                if row:
                    existing_tx_ids.add(row[0])

    # Se le transazioni esistono già, non duplicarle
    tx_to_append = [tx for tx in transactions if tx.get('transaction_id') not in existing_tx_ids]
    if not tx_to_append:
        print(f"[OK] Le transazioni sono già presenti in {csv_file}")
        return 0

    if existing_fieldnames:
        fieldnames = existing_fieldnames
        rows_to_write = []
        for tx in tx_to_append:
            row = {}
            for col in fieldnames:
                if col in tx:
                    row[col] = tx[col]
                elif col == 'sender':
                    row[col] = tx.get('sender_id', tx.get('sender_iban', ''))
                elif col == 'recipient':
                    row[col] = tx.get('recipient_id', tx.get('recipient_iban', ''))
                elif col == 'lat':
                    row[col] = tx.get('latitude', '')
                elif col == 'lng':
                    row[col] = tx.get('longitude', '')
                else:
                    row[col] = ''
            rows_to_write.append(row)
    else:
        fieldnames = [
            'transaction_id', 'sender', 'recipient', 'amount', 'timestamp',
            'lat', 'lng', 'city', 'sender_iban', 'recipient_iban'
        ]
        rows_to_write = tx_to_append

    with open(csv_file, 'a', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        for row in rows_to_write:
            writer.writerow(row)
    
    print(f"[OK] Transazioni MLRing iniettate con successo in {csv_file}")
    return len(rows_to_write)

def main():
    """Main entry point."""
    print("="*60)
    print("INJECTION: Money Laundering Ring - IBAN REALI")
    print("="*60)
    
    # 1. Carica users.json
    print("\n[1/3] Caricamento users.json...")
    alain, karl, tracy = load_users()
    
    if not all([alain, karl, tracy]):
        print("[ERROR] Uno o più utenti non trovati!")
        return
    
    print(f"  [OK] Alain: {alain['first_name']} {alain['last_name']} - IBAN: {alain['iban']}")
    print(f"  [OK] Karl-Hermann: {karl['first_name']} {karl['last_name']} - IBAN: {karl['iban']}")
    print(f"  [OK] Tracy: {tracy['first_name']} {tracy['last_name']} - IBAN: {tracy['iban']}")
    
    # 2. Genera transazioni con ciclo reale - PASSA I VALORI!
    print("\n[2/3] Generazione transazioni MLRing (Ciclo Reale)...")
    mlring_txs = generate_mlring_transactions(
        users_alain=alain,
        users_karl=karl,
        users_tracy=tracy,
        start_date=datetime(2087, 12, 9, 10, 45, 0)
    )
    
    for i, tx in enumerate(mlring_txs, 1):
        print(f"  [OK] TX {i}: {tx['sender_id']} -> {tx['recipient_id']} ({tx['amount']}€)")
    
    # 3. Appendi al CSV
    print("\n[3/3] Iniezione nel CSV...")
    count = append_transactions_to_csv(mlring_txs)
    print(f"  [OK] {count} transazioni aggiunte a transactions.csv")
    
    print("\n" + "="*60)
    print("INJECTION COMPLETE - Ready for dry_run_test.py")
    print("="*60)
    print("\nLe transazioni iniettate usano:")
    print("  - IBAN REALI di Alain, Karl-Hermann, Tracy")
    print("  - vulnerability_score = 0.20-0.25 (non zero!)")
    print("  - Ciclo chiuso: Alain -> Karl -> Tracy -> Alain")
    print("  - STESSA COORDINATA (Milan) per evitare Impossible travel!")
    print("="*60)

if __name__ == '__main__':
    main()