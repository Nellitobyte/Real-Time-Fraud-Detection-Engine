#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Run Streaming Engine - Motore di esecuzione per sistema Pub/Sub Streaming
"""

import csv
import json
import time
import logging
from datetime import datetime
from typing import Dict, Any

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

from message_broker import EventBroker
from spatial_engine import SpatialEngine
from streaming_engine import SlidingWindowCluster
from graph_analyzer import TransactionGraph


def calculate_vulnerability_score(user):
    return user.get('vulnerability_score', 0.0)


def parse_timestamp_naive(timestamp):
    try:
        return datetime.strptime(timestamp, '%Y-%m-%dT%H:%M:%S')
    except (ValueError, TypeError):
        return datetime.now()


def is_graph_anomaly(trans, graph):
    features = graph.get_risk_features(trans)
    cycles = features.get('money_laundering_cycles', [])
    if cycles:
        sender_iban = trans.get('sender_iban', '')
        recipient_iban = trans.get('recipient_iban', '')
        sender_in_cycles = any(sender_iban in cycle.get('nodes', []) for cycle in cycles)
        recipient_in_cycles = any(recipient_iban in cycle.get('nodes', []) for cycle in cycles)
        if sender_in_cycles or recipient_in_cycles:
            return True, 50.0, 'Money Laundering Ring: ' + ' -> '.join(cycles[0].get('nodes', []))
    return False, 0.0, ''


def determine_action(risk_score, message):
    if risk_score >= 0.7:
        return 'BLOCK', 'RISK HIGH: ' + message
    elif risk_score >= 0.4:
        return 'MFA_REQUIRED', 'MFA CHALLENGE: ' + message
    return 'APPROVE', message


def calculate_risk_score(trans, user, trans_features, anomaly_score, graph_anomaly_score, graph_anomaly_reason, cluster_stats=None):
    anomaly_score = anomaly_score if anomaly_score is not None else 0.0
    graph_anomaly_score = graph_anomaly_score if graph_anomaly_score is not None else 0.0
    graph_anomaly_reason = graph_anomaly_reason if graph_anomaly_reason is not None else ''
    graph_anomaly_score = min(max(float(graph_anomaly_score), 0.0), 1.0)
    
    xai_explanation = None
    if graph_anomaly_score > 0 or anomaly_score > 0.5:
        if cluster_stats and cluster_stats.get('is_initialized'):
            amount = float(trans.get('amount', 0))
            avg_amount = cluster_stats.get('avg_amount', 0)
            distance = float(trans_features.get('distance_to_biotag', 0))
            vuln_score = float(calculate_vulnerability_score(user))
            hour = parse_timestamp_naive(trans['timestamp']).hour
            avg_hour = cluster_stats.get('avg_hour') or 14
            
            amount_diff_pct = (abs(amount - avg_amount) / avg_amount * 100) if avg_amount > 0 else 0
            
            explanations = []
            if amount_diff_pct > 50:
                explanations.append(f"Amount (+{amount_diff_pct:.0f}% vs avg)")
            if abs(hour - avg_hour) > 8:
                explanations.append(f"Time ({hour:02d}:00 vs avg {avg_hour:02d}:00)")
            if distance > 500:
                explanations.append(f"Distance ({distance:.0f}km vs typical)")
            
            if explanations:
                xai_explanation = f"XAI: {', '.join(explanations)}"
    
    if graph_anomaly_score > 0:
        final_message = 'Graph: ' + graph_anomaly_reason if graph_anomaly_reason else 'Transazione legittima'
        if xai_explanation:
            final_message += f" | {xai_explanation}"
    elif anomaly_score > 0.5 and xai_explanation:
        final_message = f'Anomaly: {anomaly_score:.2f} | {xai_explanation}'
    else:
        final_message = 'Transazione legittima'
    
    risk_score = round(0.4 * anomaly_score + 0.4 * graph_anomaly_score, 3)
    return risk_score, None, final_message, xai_explanation


def build_consumer_closures(all_transactions, users_by_iban, broker, streaming_engine, spatial_engine, graph_analyzer, dashboard_file='live_dashboard_data.json'):
    try:
        with open(dashboard_file, 'w', encoding='utf-8') as df:
            json.dump({"data": []}, df, indent=2, ensure_ascii=False)
    except Exception as e:
        logger.error(f"Inizializzazione dashboard fallita: {e}")
    
    def process_incoming_transaction(trans_msg):
        trans = trans_msg
        user = users_by_iban.get(trans.get('sender_iban'), None) or trans_msg
        trans_features = {}
        user_biologics = user.get('biotag_locations', [])
        location_info, distance_to_biotag, biotag_info = spatial_engine.check_location(
            trans['recipient_iban'], streaming_engine, user_biologics, trans.get('city', ''), user.get('biotag_id')
        )
        trans_features['distance_to_biotag'] = float(distance_to_biotag) if distance_to_biotag else 0.0
        trans_features['biotag_info'] = biotag_info
        trans_features['location_info'] = location_info
        amount = float(trans.get('amount', 0))
        hour = parse_timestamp_naive(trans['timestamp']).hour
        distance_from_home = float(trans_features.get('distance_to_biotag', 0.0))
        vuln_score = float(calculate_vulnerability_score(user)) if calculate_vulnerability_score(user) else 0.0
        trans_cluster_stats = streaming_engine.add_transaction(amount, hour, distance_from_home, vuln_score, datetime.now())
        anomaly_score = trans_cluster_stats.get('anomaly_probability', 0.0)
        is_anom, graph_anomaly_score, graph_anomaly_reason = is_graph_anomaly(trans, graph_analyzer)
        risk_score, dl_loss_message, message, xai_explanation = calculate_risk_score(
            trans, user, trans_features, anomaly_score, graph_anomaly_score, graph_anomaly_reason, trans_cluster_stats
        )
        action, final_message = determine_action(risk_score, message)
        print(f"[{action}] TX #{trans['transaction_id']} | Score: {risk_score} | {final_message}")
        
        dashboard_data = {
            "timestamp": datetime.now().isoformat(),
            "transaction_id": trans['transaction_id'],
            "latitude": float(trans.get('latitude', 0)),
            "longitude": float(trans.get('longitude', 0)),
            "action": action,
            "risk_score": risk_score,
            "xai_explanation": xai_explanation or ""
        }
        
        try:
            with open(dashboard_file, 'r', encoding='utf-8') as df:
                dashboard_log = json.load(df)
        except (FileNotFoundError, json.JSONDecodeError):
            dashboard_log = {"data": []}
        
        dashboard_log['data'].append(dashboard_data)
        
        with open(dashboard_file, 'w', encoding='utf-8') as df:
            json.dump(dashboard_log, df, indent=2, ensure_ascii=False)
    
    def monitor_alerts(alert_msg):
        print()
        print('=' * 60)
        print(f"ALERT: {alert_msg.get('reason', 'UNKNOWN')}")
        print(f"   Transaction ID: {alert_msg.get('transaction_id', 'N/A')}")
        print(f"   Risk Score: {alert_msg.get('risk_score', 0)}")
        print(f"   Action: {alert_msg.get('action', 'N/A')}")
        print('=' * 60)
    
    return process_incoming_transaction, monitor_alerts


def main():
    print('=' * 80)
    print('AGENTE ANTIFRODE - STREAMING MODE')
    print('Architettura Pub/Sub Real-time')
    print('=' * 80)
    
    broker = EventBroker(num_subscribers_per_topic=2)
    
    spatial_engine = SpatialEngine()
    stream_cluster = SlidingWindowCluster(window_size=500, alpha=0.1)
    streaming_engine = stream_cluster
    graph_analyzer = TransactionGraph()
    
    with open('data/locations.json', 'r', encoding='utf-8') as f:
        locations = json.load(f)
    biotag_locations = {}
    for loc in locations:
        biotag_id = loc['biotag']
        if biotag_id not in biotag_locations:
            biotag_locations[biotag_id] = []
        biotag_locations[biotag_id].append(loc)
    
    with open('data/users.json', 'r', encoding='utf-8') as f:
        users_list = json.load(f)
    users_by_iban = {}
    for user in users_list:
        users_by_iban[user['iban']] = user
    
    with open('data/transactions.csv', 'r', encoding='utf-8', errors='replace') as f:
        reader = csv.DictReader((line.replace('\0', '') for line in f))
        all_transactions = list(reader)
    
    for tx in all_transactions:
        graph_analyzer.add_transaction(tx)
    
    process_fn, monitor_fn = build_consumer_closures(
        all_transactions, users_by_iban, broker, streaming_engine, spatial_engine, graph_analyzer
    )
    
    broker.subscribe('transactions_topic', process_fn)
    broker.subscribe('alerts_topic', monitor_fn)
    
    print('[SYSTEM] Broker inizializzato:')
    print('  - Topic: transactions_topic')
    print('  - Topic: alerts_topic')
    print('  - Subscriber per topic: 2')
    print()
    print('[SYSTEM] Producer pronto...')
    print('-' * 80)
    print('PRODUZIONE INIZIALE - In attesa del primo batch...')
    print('-' * 80)
    print()
    
    with open('data/transactions.csv', 'r', encoding='utf-8', errors='replace') as f:
        reader = csv.DictReader((line.replace('\0', '') for line in f))
        trans_count = 0
        for row in reader:
            trans_count += 1
            broker.publish('transactions_topic', row)
            time.sleep(0.05)
            if trans_count % 20 == 0:
                print(f'[PRODUCER] {trans_count} transazioni pubblicate')
    
    print('-' * 80)
    print('PRODUZIONE COMPLETATA')
    print('-' * 80)
    print(f'Totale transazioni elaborate: {trans_count}')
    print('[SYSTEM] Elaborazione in corso...')
    print('[SYSTEM] Premi Ctrl+C per uscire.')
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print('[SYSTEM] Shutdown...')
    
    print('=' * 80)
    print('SESSIONE TERMINATA')
    print('=' * 80)
    
    broker.close()


if __name__ == '__main__':
    main()