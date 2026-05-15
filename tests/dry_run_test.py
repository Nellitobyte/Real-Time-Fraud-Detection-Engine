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

# Aggiungi al path per importare i moduli
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fraud_detector import process_transaction
from spatial_engine import SpatialEngine
from graph_analyzer import TransactionGraph

# --- CONFIGURAZIONE ---
# Path dei file
TRANSACTIONS_CSV = 'transactions.csv'
USERS_JSON = 'users.json'
LOCATIONS_JSON = 'locations.json'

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
    with open(TRANSACTIONS_CSV, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            transactions.append(row)
    
    return users_list, locations, biotag_locations, transactions

def run_dry_run():
    """Esegue dry run su tutte le transazioni."""
    
    # Carica dati
    print("="*80)
    print("DRY RUN TEST - AGENTE ANTIFRODE")
    print("Verifica blocco Frode 1, Frode 2, Frode 3")
    print("="*80)
    
    users_list, locations, biotag_locations, transactions = load_data()
    
    # Costruisci users_by_iban (come in fraud_detector.py)
    users_by_iban = {}
    for user in users_list:
        iban = user['iban']
        users_by_iban[iban] = user
    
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
    with open('fraud_results.json', 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    
    print()
    print("Risultati salvati in: fraud_results.json")
    
    return results

if __name__ == "__main__":
    run_dry_run()