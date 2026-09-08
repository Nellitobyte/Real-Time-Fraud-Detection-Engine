#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Run Streaming Engine - Motore di esecuzione per sistema Pub/Sub Streaming
Implementazione Impossible Travel e Penalità Importo Estremo
"""

import csv
import json
import time
import math
import logging
import threading
from datetime import datetime
from typing import Dict, Any, List, Tuple

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

from message_broker import EventBroker
from spatial_engine import SpatialEngine
from streaming_engine import SlidingWindowCluster
from graph_analyzer import TransactionGraph


# Costanti di configurazione
IMPOSSIBLE_TRAVEL_SPEED_KMH = 800.0  # Soglia velocità per impossible travel (km/h)
EXTREME_AMOUNT_THRESHOLD = 5000.0    # Soglia per penalità importo estremo
IMPOSSIBLE_TRAVEL_PENALTY = 0.5      # Malus per impossible travel
EXTREME_AMOUNT_PENALTY = 0.4         # Malus per importo estremo

# Raggio della Terra in km per formula Haversine
EARTH_RADIUS_KM = 6371.0


def calculate_vulnerability_score(user):
    return user.get('vulnerability_score', 0.0)


def parse_timestamp_naive(timestamp):
    if not timestamp:
        return datetime.now()
    if isinstance(timestamp, datetime):
        return timestamp.replace(tzinfo=None)
    ts = str(timestamp).strip('"\'').strip()
    if ts.endswith('Z'):
        ts = ts[:-1]
    try:
        if 'T' in ts:
            return datetime.fromisoformat(ts).replace(tzinfo=None)
        if len(ts) >= 10:
            return datetime.strptime(ts[:10], '%Y-%m-%d')
        return datetime.now()
    except (ValueError, TypeError):
        return datetime.now()


def parse_timestamp_full(timestamp):
    """Parsing completo del timestamp garantendo datetime naive per confronti sicuri."""
    return parse_timestamp_naive(timestamp)


def haversine_distance(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Calcola la distanza in km tra due punti usando la formula Haversine."""
    lat1_rad = math.radians(lat1)
    lat2_rad = math.radians(lat2)
    delta_lat = math.radians(lat2 - lat1)
    delta_lon = math.radians(lon2 - lon1)
    
    a = math.sin(delta_lat / 2) ** 2 + \
        math.cos(lat1_rad) * math.cos(lat2_rad) * math.sin(delta_lon / 2) ** 2
    c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
    
    return EARTH_RADIUS_KM * c


def is_graph_anomaly(trans, graph):
    features = graph.get_risk_features(trans)
    cycles = features.get('money_laundering_cycles', [])
    if cycles:
        sender_iban = trans.get('sender_iban') or trans.get('from_iban') or trans.get('sender') or ''
        recipient_iban = trans.get('recipient_iban') or trans.get('to_iban') or trans.get('recipient') or ''
        sender_in_cycles = any(sender_iban in cycle.get('nodes', []) for cycle in cycles)
        recipient_in_cycles = any(recipient_iban in cycle.get('nodes', []) for cycle in cycles)
        if sender_in_cycles or recipient_in_cycles:
            return True, 50.0, 'Money Laundering Ring: ' + ' -> '.join(cycles[0].get('nodes', []))
    return False, 0.0, ''


def determine_action(risk_score, message):
    """Determina l'azione basata sul risk_score con soglie specifiche:
    - BLOCK: >= 0.70 (Rosso)
    - MFA_REQUIRED: >= 0.40 (Arancione)
    - APPROVE: < 0.40 (Verde)
    """
    if risk_score >= 0.7:
        return 'BLOCK', 'RISK HIGH: ' + message
    elif risk_score >= 0.4:
        return 'MFA_REQUIRED', 'MFA CHALLENGE: ' + message
    return 'APPROVE', message


def check_impossible_travel(sender_iban, current_lat, current_lng, current_timestamp, 
                           cache) -> Tuple[bool, float, str]:
    """
    Controlla se c'è un impossibile travel dal sender.
    
    Ritorna: (impossible_travel, velocità_kmh, xai_explanation)
    """
    xai_parts = []
    
    if sender_iban not in cache:
        return False, 0.0, ""
    
    prev_pos = cache[sender_iban]
    prev_lat, prev_lng, prev_timestamp = prev_pos['lat'], prev_pos['lng'], prev_pos['timestamp']
    
    # Calcola distanza in km
    distance_km = haversine_distance(prev_lat, prev_lng, current_lat, current_lng)
    
    # Calcola differenza in ore (convertendo timestamp se necessario)
    current_dt = parse_timestamp_full(current_timestamp)
    prev_dt = parse_timestamp_full(prev_timestamp)
    time_diff_hours = (current_dt - prev_dt).total_seconds() / 3600
    
    if time_diff_hours <= 0:
        return False, 0.0, ""
    
    # Calcola velocità in km/h
    speed_kmh = distance_km / time_diff_hours
    
    logger.debug(f"Sender {sender_iban}: distanza={distance_km:.2f}km, tempo={time_diff_hours:.2f}h, velocità={speed_kmh:.2f}km/h")
    
    if speed_kmh > IMPOSSIBLE_TRAVEL_SPEED_KMH:
        xai_parts.append("Impossible Travel rilevato")
        return True, speed_kmh, ", ".join(xai_parts)
    
    return False, speed_kmh, ",".join(xai_parts)


def add_impossible_travel_penalty(xai_explanation) -> str:
    """Aggiunge XAI per impossible travel."""
    if "Impossible Travel rilevato" in xai_explanation:
        return xai_explanation + ", Impossible Travel rilevato"
    return xai_explanation


def add_extreme_amount_penalty(xai_explanation, amount) -> str:
    """Aggiunge XAI per importo anomalo estremo."""
    if amount > EXTREME_AMOUNT_THRESHOLD:
        if "Importo anomalo estremo" not in xai_explanation:
            xai_explanation += ", Importo anomalo estremo"
    return xai_explanation


def calculate_risk_score(trans, user, trans_features, anomaly_score, graph_anomaly_score, 
                         graph_anomaly_reason, cluster_stats=None, user_location_cache=None):
    """
    Calcola il risk_score per una transazione.
    
    Args:
        trans: Dizionario transazione
        user: Dizionario utente
        trans_features: Dizionario features della transazione
        anomaly_score: Score anomalia streaming
        graph_anomaly_score: Score anomalia grafico
        graph_anomaly_reason: Ragione anomalia grafico
        cluster_stats: Statistiche cluster
        user_location_cache: Cache di posizione per impossible travel
    
    Ritorna:
        Tuple di (risk_score, dl_loss_message, message, xai_explanation)
    """
    anomaly_score = anomaly_score if anomaly_score is not None else 0.0
    graph_anomaly_score = graph_anomaly_score if graph_anomaly_score is not None else 0.0
    graph_anomaly_reason = graph_anomaly_reason if graph_anomaly_reason is not None else ''
    graph_anomaly_score = min(max(float(graph_anomaly_score), 0.0), 1.0)
    
    # xai_explanation parte dalle spiegazioni XAI (clustering)
    xai_explanation = None
    if graph_anomaly_score > 0 or anomaly_score > 0.5:
        if cluster_stats and cluster_stats.get('is_initialized'):
            amount = float(trans.get('amount', 0))
            avg_amount = cluster_stats.get('avg_amount', 0)
            distance = float(trans_features.get('distance_to_biotag', 0))
            vuln_score = float(calculate_vulnerability_score(user))
            hour = parse_timestamp_naive(trans.get('timestamp', '2026-01-01T14:00:00')).hour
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
    
    # Calcola risk_score base
    risk_score = round(0.4 * anomaly_score + 0.4 * graph_anomaly_score, 3)
    
    # Applica penalità impossibile travel SE esiste cache
    if user_location_cache is not None:
        sender_iban = trans.get('sender_iban', '')
        current_lat = float(trans.get('latitude', 0))
        current_lng = float(trans.get('longitude', 0))
        current_timestamp = trans.get('timestamp', '')
        
        impossible_travel, speed_kmh, it_xai = check_impossible_travel(
            sender_iban, current_lat, current_lng, current_timestamp, user_location_cache
        )
        
        if impossible_travel:
            risk_score += IMPOSSIBLE_TRAVEL_PENALTY
            if xai_explanation:
                xai_explanation = add_impossible_travel_penalty(xai_explanation)
            else:
                xai_explanation = it_xai
            
            # Aggiorna cache con nuova posizione
            user_location_cache[sender_iban] = {
                'lat': current_lat,
                'lng': current_lng,
                'timestamp': current_timestamp
            }
    
    # Applica penalità importo estremo
    amount = float(trans.get('amount', 0))
    if amount > EXTREME_AMOUNT_THRESHOLD:
        risk_score += EXTREME_AMOUNT_PENALTY
        if xai_explanation:
            xai_explanation = add_extreme_amount_penalty(xai_explanation, amount)
        else:
            xai_explanation = "Importo anomalo estremo"
    
    # Aggiorna cache anche per le transazioni senza impossible travel
    if user_location_cache is not None:
        sender_iban = trans.get('sender_iban', '')
        current_lat = float(trans.get('latitude', 0))
        current_lng = float(trans.get('longitude', 0))
        current_timestamp = trans.get('timestamp', '')
        user_location_cache[sender_iban] = {
            'lat': current_lat,
            'lng': current_lng,
            'timestamp': current_timestamp
        }
    
    # Clamp del risk_score a 1.0
    risk_score = min(risk_score, 1.0)
    
    risk_score = round(risk_score, 3)
    return risk_score, None, final_message, xai_explanation


def build_consumer_closures(all_transactions, users_by_iban, broker, streaming_engine, 
                            spatial_engine, graph_analyzer, dashboard_file='live_dashboard_data.json',
                            user_location_cache=None):
    """
    Costruisce le funzioni di processing per il broker.
    
    Args:
        all_transactions: Lista di tutte le transazioni
        users_by_iban: Dizionario utenti mappati per iban
        broker: EventBroker istanza
        streaming_engine: Streaming engine instance
        spatial_engine: Spatial engine instance
        graph_analyzer: Graph analyzer instance
        dashboard_file: File JSON per la dashboard
        user_location_cache: Cache condivisa per impossible travel (opzionale, se None crea cache interna)
    
    Returns:
        Tuple di (process_fn, monitor_fn)
    """
    try:
        with open(dashboard_file, 'w', encoding='utf-8') as df:
            json.dump({"data": []}, df, indent=2, ensure_ascii=False)
    except Exception as e:
        logger.error(f"Inizializzazione dashboard fallita: {e}")
    
    # Se user_location_cache è None, crea una cache interna
    if user_location_cache is None:
        user_location_cache = {}
    
    # Assicurati che user_location_cache sia un dizionario modificabile
    if not isinstance(user_location_cache, dict):
        user_location_cache = {}
    
    dashboard_lock = threading.Lock()
    
    # Mappa campi CSV vecchi a nuovi nomi
    CSV_FIELD_MAPPING = {
        'sender': 'sender_iban',
        'recipient': 'recipient_iban',
        'lat': 'latitude',
        'lng': 'longitude',
        'city': 'city',
        'amount': 'amount',
        'timestamp': 'timestamp',
        'transaction_id': 'transaction_id',
    }
    
    def process_incoming_transaction(trans_msg):
        trans = trans_msg
        
        # Mappa campi CSV preservando tutti i campi originali
        trans_for_calc = dict(trans)
        for old_field, new_field in CSV_FIELD_MAPPING.items():
            if old_field in trans:
                trans_for_calc[new_field] = trans[old_field]
        
        sender_val = trans_for_calc.get('sender_iban') or trans.get('sender', '')
        user_dict = users_by_iban.get(sender_val, None)
        
        if user_dict is None and sender_val:
            clean_s = str(sender_val).lower().replace(' ', '').replace('-', '')
            user_dict = users_by_iban.get(clean_s, None)
            if user_dict is None:
                for u in users_by_iban.values():
                    if isinstance(u, dict):
                        fn = u.get('first_name', '').strip().lower()
                        ln = u.get('last_name', '').strip().lower()
                        if clean_s and (clean_s == f"{fn}{ln}".replace('-', '') or (ln and (clean_s.startswith(ln) or clean_s.endswith(ln))) or (fn and (clean_s.startswith(fn) or clean_s.endswith(fn)))):
                            user_dict = u
                            break
        
        # Se non troviamo l'utente, creiamo un utente di base
        if user_dict is None:
            user_dict = {
                'iban': sender_val,
                'name': 'Unknown User',
                'features': {},
                'biotag_locations': [],
                'transactions': []
            }
        
        # user è sempre un dizionario (utente o fallback)
        user = user_dict
        
        trans_features = {}
        user_biologics = user.get('biotag_locations', [])
        recipient_val = trans_for_calc.get('recipient_iban') or trans.get('recipient', '')
        city_val = trans_for_calc.get('city') or trans.get('city', '')
        location_info, distance_to_biotag, biotag_info = spatial_engine.check_location(
            recipient_val, streaming_engine, 
            user_biologics, city_val, user.get('biotag_id')
        )
        trans_features['distance_to_biotag'] = float(distance_to_biotag) if distance_to_biotag else 0.0
        trans_features['biotag_info'] = biotag_info
        trans_features['location_info'] = location_info
        try:
            amount = float(trans.get('amount') or 0.0)
        except (ValueError, TypeError):
            amount = 0.0
        hour = parse_timestamp_naive(trans.get('timestamp', '2026-01-01T14:00:00')).hour
        distance_from_home = float(trans_features.get('distance_to_biotag', 0.0))
        vuln_score = float(calculate_vulnerability_score(user)) if calculate_vulnerability_score(user) else 0.0
        trans_cluster_stats = streaming_engine.add_transaction(amount, hour, distance_from_home, vuln_score, datetime.now())
        anomaly_score = trans_cluster_stats.get('anomaly_probability', 0.0)
        is_anom, graph_anomaly_score, graph_anomaly_reason = is_graph_anomaly(trans_for_calc, graph_analyzer)
        
        # Calcola risk_score passando user_location_cache
        risk_score, dl_loss_message, message, xai_explanation = calculate_risk_score(
            trans_for_calc, user, trans_features, anomaly_score, graph_anomaly_score, 
            graph_anomaly_reason, trans_cluster_stats, user_location_cache
        )
        
        # Determina l'azione
        action, final_message = determine_action(risk_score, message)
        tx_id = trans_for_calc.get('transaction_id', trans_for_calc.get('TransactionID', 'UNKNOWN_TX'))
        print(f"[{action}] TX #{tx_id} | Score: {risk_score} | {final_message}")
        
        try:
            lat_val = float(trans_for_calc.get('latitude') or trans_for_calc.get('lat') or 0.0)
        except (ValueError, TypeError):
            lat_val = 0.0
        try:
            lng_val = float(trans_for_calc.get('longitude') or trans_for_calc.get('lng') or 0.0)
        except (ValueError, TypeError):
            lng_val = 0.0

        dashboard_data = {
            "timestamp": datetime.now().isoformat(),
            "transaction_id": str(tx_id),
            "latitude": lat_val,
            "longitude": lng_val,
            "action": action,
            "risk_score": risk_score,
            "xai_explanation": xai_explanation or ""
        }
        
        with dashboard_lock:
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
    
    with open('data/users.json', 'r', encoding='utf-8-sig') as f:
        users_list = json.load(f)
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
    
    with open('data/transactions.csv', 'r', encoding='utf-8-sig', errors='replace') as f:
        reader = csv.DictReader((line.replace('\0', '') for line in f))
        all_transactions = list(reader)
    
    # Inizializza cache globale per impossible travel
    user_location_cache = {}
    
    for tx in all_transactions:
        graph_analyzer.add_transaction(tx)
    
    process_fn, monitor_fn = build_consumer_closures(
        all_transactions, users_by_iban, broker, streaming_engine, 
        spatial_engine, graph_analyzer, user_location_cache=user_location_cache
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
    
    with open('data/transactions.csv', 'r', encoding='utf-8-sig', errors='replace') as f:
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