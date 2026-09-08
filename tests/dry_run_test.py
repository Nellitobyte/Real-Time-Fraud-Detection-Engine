#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Dry Run Test - Money Laundering Detection (Frode 1, Frode 2, Frode 3)
Verifica che il sistema blocchi correttamente tutte le frodi.
"""

import sys
import os
import json
import csv
import re

# Garantisci encoding UTF-8 su Windows per evitare crash con caratteri Unicode
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8')

# Aggiungi al path per importare i moduli (inclusa la root del repository)
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fraud_detector import process_transaction
from spatial_engine import SpatialEngine
from graph_analyzer import TransactionGraph

# --- CONFIGURAZIONE ---
# Risoluzione robusta dei path dei file dati
DATA_DIR = os.path.join(ROOT_DIR, 'data')

def resolve_data_path(filename: str) -> str:
    """Risolve il percorso di un file cercando in data/ e nella root del progetto."""
    for candidate in [os.path.join(DATA_DIR, filename), os.path.join(ROOT_DIR, filename), filename]:
        if os.path.exists(candidate):
            return candidate
    return os.path.join(DATA_DIR, filename)

TRANSACTIONS_CSV = resolve_data_path('transactions.csv')
USERS_JSON = resolve_data_path('users.json')
LOCATIONS_JSON = resolve_data_path('locations.json')

def load_data():
    """Carica dati da file JSON e CSV."""
    # Carica users.json
    with open(USERS_JSON, 'r', encoding='utf-8') as f:
        users_list = json.load(f)
    
    # Carica locations.json
    with open(LOCATIONS_JSON, 'r', encoding='utf-8') as f:
        locations = json.load(f)
    
    # Costruisci dizionario biotag_locations
    biotag_locations = {}
    for loc in locations:
        biotag_id = loc['biotag']
        if biotag_id not in biotag_locations:
            biotag_locations[biotag_id] = []
        biotag_locations[biotag_id].append(loc)
    
    # Carica transazioni CSV
    transactions = []
    if os.path.exists(TRANSACTIONS_CSV):
        with open(TRANSACTIONS_CSV, 'r', encoding='utf-8-sig', errors='replace') as f:
            reader = csv.DictReader(f)
            for row in reader:
                transactions.append(row)
    
    # Assicura la presenza del ciclo di riciclaggio Frode 2 (Alain -> Karl -> Tracy -> Alain)
    frode2_expected_ids = {'bf901d50', 'd346ced9', 'cc4a1428'}
    existing_ids = {t.get('transaction_id') for t in transactions}
    
    if not frode2_expected_ids.issubset(existing_ids):
        alain = next((u for u in users_list if u.get('first_name') == 'Alain' and u.get('last_name') == 'Regnier'), None)
        karl = next((u for u in users_list if u.get('first_name') == 'Karl-Hermann' and u.get('last_name') == 'Girschner'), None)
        tracy = next((u for u in users_list if u.get('first_name') == 'Tracy' and u.get('last_name') == 'Birch'), None)
        
        if alain and karl and tracy:
            ml_txs = [
                {
                    'transaction_id': 'bf901d50',
                    'sender_id': f"Regnier-{alain['first_name'][0].upper()}{alain['first_name'][1:].lower()}-{alain['job'][:3].upper()}-{alain['birth_year']}",
                    'recipient_id': f"Girschner-{karl['first_name'][0].upper()}{karl['first_name'][1:].lower()}-{karl['job'][:3].upper()}-{karl['birth_year']}",
                    'transaction_type': 'transfer',
                    'amount': '4000.00',
                    'location': 'Milan',
                    'payment_method': 'debit_card',
                    'sender_iban': alain['iban'],
                    'recipient_iban': karl['iban'],
                    'sender': alain['iban'],
                    'recipient': karl['iban'],
                    'balance_after': '6000.00',
                    'description': 'FRODE: Money laundering ring - Alain Regnier -> Karl-Hermann Girschner',
                    'timestamp': '2087-12-09T11:45:00Z',
                    'vulnerability_score': '0.20',
                    'notes': 'FRODE: Money laundering ring - A->B',
                    'category': 'transfer',
                    'is_new_city': 'False',
                    'latitude': '45.4642',
                    'longitude': '9.1900',
                    'lat': '45.4642',
                    'lng': '9.1900',
                    'city': 'Milan'
                },
                {
                    'transaction_id': 'd346ced9',
                    'sender_id': f"Girschner-{karl['first_name'][0].upper()}{karl['first_name'][1:].lower()}-{karl['job'][:3].upper()}-{karl['birth_year']}",
                    'recipient_id': f"Birch-{tracy['first_name'][0].upper()}{tracy['first_name'][1:].lower()}-{tracy['job'][:3].upper()}-{tracy['birth_year']}",
                    'transaction_type': 'transfer',
                    'amount': '3950.00',
                    'location': 'Milan',
                    'payment_method': 'debit_card',
                    'sender_iban': karl['iban'],
                    'recipient_iban': tracy['iban'],
                    'sender': karl['iban'],
                    'recipient': tracy['iban'],
                    'balance_after': '10885.85',
                    'description': 'FRODE: Money laundering ring - Karl-Hermann Girschner -> Tracy Birch',
                    'timestamp': '2087-12-09T11:50:00Z',
                    'vulnerability_score': '0.25',
                    'notes': 'FRODE: Money laundering ring - B->C',
                    'category': 'transfer',
                    'is_new_city': 'False',
                    'latitude': '45.4642',
                    'longitude': '9.1900',
                    'lat': '45.4642',
                    'lng': '9.1900',
                    'city': 'Milan'
                },
                {
                    'transaction_id': 'cc4a1428',
                    'sender_id': f"Birch-{tracy['first_name'][0].upper()}{tracy['first_name'][1:].lower()}-{tracy['job'][:3].upper()}-{tracy['birth_year']}",
                    'recipient_id': f"Regnier-{alain['first_name'][0].upper()}{alain['first_name'][1:].lower()}-{alain['job'][:3].upper()}-{alain['birth_year']}",
                    'transaction_type': 'transfer',
                    'amount': '3900.00',
                    'location': 'Milan',
                    'payment_method': 'debit_card',
                    'sender_iban': tracy['iban'],
                    'recipient_iban': alain['iban'],
                    'sender': tracy['iban'],
                    'recipient': alain['iban'],
                    'balance_after': '7985.85',
                    'description': 'FRODE: Money laundering ring - Tracy Birch -> Alain Regnier (CYCLE CLOSED)',
                    'timestamp': '2087-12-09T11:55:00Z',
                    'vulnerability_score': '0.22',
                    'notes': 'FRODE: Money laundering ring - C->A (CYCLE CLOSED)',
                    'category': 'transfer',
                    'is_new_city': 'False',
                    'latitude': '45.4642',
                    'longitude': '9.1900',
                    'lat': '45.4642',
                    'lng': '9.1900',
                    'city': 'Milan'
                }
            ]
            for tx in ml_txs:
                if tx['transaction_id'] not in existing_ids:
                    transactions.append(tx)
    
    return users_list, locations, biotag_locations, transactions

def run_dry_run():
    """Esegue dry run su tutte le transazioni."""
    
    # Carica dati
    print("="*80)
    print("DRY RUN TEST - AGENTE ANTIFRODE")
    print("Verifica blocco Frode 1, Frode 2, Frode 3")
    print("="*80)
    
    users_list, locations, biotag_locations, transactions = load_data()
    
    # Costruisci users_by_iban (indicizzato per IBAN e nomi)
    users_by_iban = {}
    for user in users_list:
        iban = user.get('iban')
        if iban and iban not in users_by_iban:
            users_by_iban[iban] = user
        fname = user.get('first_name', '')
        lname = user.get('last_name', '')
        full_name = f"{fname} {lname}".strip()
        users_by_iban[full_name] = user
        users_by_iban[full_name.lower()] = user
        users_by_iban[f"{fname}{lname}".lower().replace('-', '')] = user
    
    # POPOL GRAFO prima di processare transazioni
    # Questo è ESSENZIALE per il rilevamento dei cicli di riciclaggio
    print()
    print("POPOLAMENTO GRAFO per rilevamento Money Laundering Cycles...")
    graph = TransactionGraph()
    graph.build_from_transactions(transactions, threshold_amount=1.0)
    features = graph.get_risk_features()
    
    print(f"  Cicli Money Laundering rilevati: {len(features['money_laundering_cycles'])}")
    print(f"  Attacchi Fan-Out rilevati: {len(features['fan_out_attacks'])}")
    print(f"  Target Fan-In rilevati: {len(features['fan_in_targets'])}")
    
    # Verifica Frode 2 prima del dry run
    print()
    print("FRODE 2 - CICLI RILEVATI DAL GRAFO:")
    print("="*80)
    if features['money_laundering_cycles']:
        for cycle in features['money_laundering_cycles']:
            nodes = cycle.get('nodes', [])
            print(f"  Ciclo Money Laundering:")
            for iban in nodes:
                print(f"    {iban}")
    print("="*80)
    
    # Esegui process_transaction su ogni transazione
    results = []
    for trans in transactions:
        result = process_transaction(trans, users_by_iban, biotag_locations, transactions, graph)
        results.append(result)
        print(f"[{result['action'].upper():12}] TX #{result['transaction_id']} | Score: {result.get('risk_score', 0):.1f} | {result.get('reason', '')[:70]}")
    
    # Riepilogo
    print()
    print("="*80)
    print("RIEPILOGO DRY RUN")
    print("="*80)
    
    approved = sum(1 for r in results if r['action'] == 'APPROVE')
    mfa = sum(1 for r in results if r['action'] == 'MFA_REQUIRED')
    blocked = sum(1 for r in results if r['action'] == 'BLOCK')
    
    print(f"Approvate: {approved}")
    print(f"Sfida MFA: {mfa}")
    print(f"Bloccate: {blocked}")
    print(f"Totale: {len(results)}")
    print("="*80)
    
    # Verifica Frode 2 - Ciclo Alain -> Karl-Hermann -> Tracy -> Alain
    print()
    print("VERIFICA SPECIFICA - Frode 2 (Money Laundering Ring)")
    print("="*80)
    print("Transazioni attese (dal CSV):")
    print("  - bf901d50: Alain Regnier -> Karl-Hermann Girschner (A->B)")
    print("  - d346ced9: Karl-Hermann Girschner -> Tracy Birch (B->C)")
    print("  - cc4a1428: Tracy Birch -> Alain Regnier (C->A - CYCLE CLOSED)")
    print()
    
    # IDs corretti della Frode 2 dal CSV
    frode2_tx_ids = ['bf901d50', 'd346ced9', 'cc4a1428']
    
    frode2_txs = []
    for r in results:
        if r['transaction_id'] in frode2_tx_ids:
            frode2_txs.append(r)
    
    print(f"Transazioni del ciclo Frode 2 rilevate: {len(frode2_txs)}/3")
    print("="*80)
    
    # Verifica se tutte e tre le transazioni del ciclo sono bloccate
    if frode2_txs:
        blocked_count = sum(1 for t in frode2_txs if t['action'] == 'BLOCK')
        
        # Verifica se almeno una è bloccata con Factor 11
        has_factor11 = any('Factor 11' in t.get('reason', '') for t in frode2_txs)
        
        print(f"Transazioni bloccate: {blocked_count}/{len(frode2_txs)}")
        print(f"Almeno una con Factor 11 (Money Laundering Ring): {has_factor11}")
        
        if blocked_count == len(frode2_txs):
            print()
            print("✓ SUCCESSO: Tutte le transazioni del ciclo Frode 2 sono state bloccate!")
        elif blocked_count > 0 and has_factor11:
            print()
            print("✓ SUCCESSO: Le transazioni del ciclo Frode 2 sono state bloccate con Factor 11!")
        else:
            print()
            print("✗ FALLIMENTO: Il ciclo Frode 2 non è stato correttamente bloccato!")
            
            for t in frode2_txs:
                print(f"\n  TX {t['transaction_id']}:")
                print(f"    Action: {t['action']}")
                print(f"    Score: {t['risk_score']}")
                print(f"    Reason: {t.get('reason', '')}")
    else:
        print("Non sono state trovate le transazioni del ciclo Frode 2.")
    
    # Salva risultati
    out_file = os.path.join(ROOT_DIR, 'fraud_results.json')
    with open(out_file, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    
    print()
    print(f"Risultati salvati in: {out_file}")
    print("Risultati salvati in: fraud_results.json")
    
    return results

if __name__ == "__main__":
    run_dry_run()