#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Script per verificare le chiavi delle transazioni nel CSV."""

import csv

with open('transactions.csv', 'r', encoding='utf-8') as f:
    rows = list(csv.DictReader(f))

print('=== VERIFICA CHIavi TRANSAZIONI CSV ===')
print(f'Totale transazioni: {len(rows)}')
print()

if rows:
    first_tx = rows[0]
    print('Prima transazione (chiavi):')
    for key in first_tx.keys():
        print(f'  - {key}')
    print()
    print('Primi 3 campioni di transazioni:')
    for i, t in enumerate(rows[:3], 1):
        print(f'  TX #{i}: {t.get("transaction_id", "N/A")}')
        sender = t.get('sender_iban', t.get('from_iban', 'N/A'))
        recipient = t.get('recipient_iban', t.get('to_iban', 'N/A'))
        print(f'    sender_iban: {sender}')
        print(f'    from_iban:   {t.get("from_iban", "N/A")}')
        print(f'    recipient_iban: {recipient}')
        print(f'    to_iban:       {t.get("to_iban", "N/A")}')
        print()

print('=== VERIFICA COMPLETATA ===')