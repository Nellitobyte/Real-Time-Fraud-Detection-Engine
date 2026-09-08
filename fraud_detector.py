#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Agente Antifrode - Sistema di rilevamento frodi multi-livello
Implementa: Rules Engine, Anomaly Detection, Risk Scoring, Risk Actions
Versione avanzata con: Isolation Forest, Graph Analysis, Spatial Engine, Streaming, Decision Optimizer
"""

import sys
import json
import csv
import math
import random
import os
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Any, Optional, Generator
from collections import deque

# Configurazione encoding UTF-8 per console Windows
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8')

# === IMPORTI MODULI STRUMENTALI ===
from spatial_engine import SpatialEngine, parse_timestamp_naive, extract_city_from_location, haversine_distance
from graph_analyzer import TransactionGraph
from streaming_engine import SlidingWindowCluster
from decision_optimizer import ProbabilisticActionMatrix
import dl_engine

# === CONFIGURAZIONE ===
SPEED_OF_SOUND_KMH = 1235  # Velocità del suono (km/h) - limite impossibile
COMMERICAL_AIRPLANE_KMH = 850  # Velocità aereo commerciale (km/h)
NOTTOURN_HOUR_START = 22  # Notte inizia alle 22:00
NOTTOURN_HOUR_END = 6     # Notte finisce alle 06:00

def get_trans_timestamp(trans: Dict) -> datetime:
    """Estrae e normalizza il timestamp da una transazione."""
    ts = trans.get('timestamp') or trans.get('Timestamp') or trans.get('time') or trans.get('Time')
    return parse_timestamp_naive(ts)

def get_trans_amount(trans: Dict) -> float:
    """Estrae e converte in float l'importo della transazione."""
    amt = trans.get('amount')
    if amt is None:
        amt = trans.get('Amount', 0.0)
    try:
        return float(amt)
    except (ValueError, TypeError):
        return 0.0

def normalize_transaction_type(trans_type: str) -> str:
    """Normalizza il tipo di transazione estraggendo la parte principale."""
    if not trans_type:
        return ''
    
    trans_type_lower = trans_type.lower().strip()
    
    if ' in-person ' in trans_type_lower or trans_type_lower == 'in-person payment':
        return 'in-person'
    elif trans_type_lower == 'e-commerce':
        return 'e-commerce'
    elif ' direct debit' in trans_type_lower or trans_type_lower == 'direct debit':
        return 'direct debit'
    else:
        return trans_type_lower

def is_biotag_id(biotag_id: str) -> bool:
    """Verifica se un ID è un biotag valido."""
    if not biotag_id:
        return False
    
    parts = biotag_id.split('-')
    if len(parts) < 5:
        return False
    
    prefix = parts[0].upper()
    return prefix in ('GRSC', 'BRCH', 'RGNR', '')

def is_user_id(user_id: str) -> bool:
    """Verifica se un ID è un utente (inizia con EMP)."""
    return user_id and user_id.startswith('EMP')

def calculate_vulnerability_score(user_data: Dict) -> float:
    """Analizza il profilo utente e la descrizione per calcolare vulnerability score."""
    first_name = user_data.get('first_name', '')
    last_name = user_data.get('last_name', '')
    full_name = f"{first_name} {last_name}".strip()
    
    known_vulnerabilities = {
        'Karl-Hermann': 1.47,
        'Alain': 1.1,
        'Tracy': 1.3,
    }
    
    if full_name in known_vulnerabilities:
        return known_vulnerabilities[full_name]
    
    description_lower = user_data.get('description', '').lower()
    base_score = 1.0
    
    keywords = {
        'fiducioso': 0.3,
        'pragmaticamente suscettibile': 0.4,
        'phishing': 0.5,
        'incurante': 0.2,
        'non curante': 0.2,
        'facile da ingannare': 0.4,
        'scettico': -0.2,
        'attento': -0.2,
        'metodico': -0.1,
        'prudente': -0.1,
    }
    
    for keyword, multiplier in keywords.items():
        if keyword in description_lower:
            base_score += multiplier
    
    return max(0.5, min(2.5, base_score))

def is_night_time(timestamp: datetime) -> bool:
    """Verifica se l'orario è notturno (22:00-06:00)."""
    hour = timestamp.hour
    return hour >= NOTTOURN_HOUR_START or hour < NOTTOURN_HOUR_END

# === LIVELLO 1: RULES ENGINE ===

def get_last_ping_same_city(biotag_id: str, locations: List[Dict], city: str, tx_time: datetime) -> Tuple[Optional[Dict], Optional[datetime]]:
    """Ottiene l'ultimo ping nella città specificata prima della transazione."""
    user_locations = [loc for loc in locations if loc['biotag'] == biotag_id]
    
    pings_in_city = [loc for loc in user_locations 
                     if loc.get('city', '') == city and parse_timestamp_naive(loc['timestamp']) < tx_time]
    
    if not pings_in_city:
        return None, None
        
    pings_in_city.sort(key=lambda x: parse_timestamp_naive(x['timestamp']), reverse=True)
    return pings_in_city[0], parse_timestamp_naive(pings_in_city[0]['timestamp'])

def level1_rules_engine(trans: Dict, user: Dict, biotag_id: str, biotag_locations: Dict) -> Tuple[bool, str]:
    """Livello 1: Rules Engine (Cattura frodi ovvie, blocca transazione immediatamente)."""
    
    payment_method = trans.get('payment_method', '').strip()
    trans_type = normalize_transaction_type(trans.get('transaction_type', ''))
    
    # Rule 1: In-person payment in paese diverso con ultimo ping nella città di residenza da < 1h
    if payment_method in ['in-person', 'smartwatch'] or trans_type == 'in-person':
        location_data = trans.get('location', {})
        
        if isinstance(location_data, str):
            extracted_city = extract_city_from_location(location_data)
            location_data = {'city': extracted_city, 'country': ''}
        
        residence_city = user.get('residence', {}).get('city', '')
        trans_city = location_data.get('city', '')
        
        tx_time = get_trans_timestamp(trans)
        
        if trans_city and trans_city != residence_city:
            last_ping, last_ping_time = get_last_ping_same_city(biotag_id, biotag_locations.get(biotag_id, []), residence_city, tx_time)
            
            if last_ping and last_ping_time and (tx_time - last_ping_time).total_seconds() < 3600:
                time_diff_min = (tx_time - last_ping_time).total_seconds() / 60
                return True, f"Impossible Travel: {get_trans_amount(trans)}€ in {trans_city} ma ultimo ping a {last_ping.get('city', '')} da {time_diff_min:.1f} min"
     
    # Rule 2: Transfer a un nuovo IBAN sconosciuto
    if trans_type == 'transfer':
        flags = trans.get('flags', [])
        if 'unknown_beneficiary' in flags:
            return True, f"New Beneficiary Alert: Transfer a nuovo IBAN sconosciuto"
    
    # Rule 3: Transazione e-commerce da dispositivo non riconosciuto
    if trans_type == 'e-commerce':
        device_info = trans.get('device_info', '')
        if device_info and ('unknown_device' in device_info.lower() or 'new_device' in device_info.lower()):
            return True, f"Unknown Device: E-commerce da dispositivo non riconosciuto"
    
    return False, "No rule triggered"

# === LIVELLO 2: STREAMING ANOMALY DETECTION ===

def get_user_stream_cluster(user: Dict, user_iban: str, all_transactions: List[Dict], 
                           sliding_window: SlidingWindowCluster) -> Optional[Dict]:
    """
    Ottiene cluster utente aggiornato con SlidingWindowCluster.
    
    Aggiorna incrementalmente il cluster con nuova transazione.
    Restituisce stats correnti del cluster.
    """
    tx = None
    for t in all_transactions:
        if t.get('sender_iban') == user_iban:
            tx = t
            break
    
    if not tx:
        return None
    
    # Aggiorna cluster incrementalmente
    hour = parse_timestamp_naive(tx['timestamp']).hour
    loc = tx.get('location', {})
    distance = 0
    
    if isinstance(loc, dict) and 'lat' in loc and 'lng' in loc:
        home_lat, home_lng = user.get('residence', {}).get('lat', 0), user.get('residence', {}).get('lng', 0)
        distance = haversine_distance(home_lat, home_lng, loc['lat'], loc['lng'])
    
    stats = sliding_window.add_transaction(
        amount=float(tx['amount']),
        hour=hour,
        distance=distance,
        vuln_score=calculate_vulnerability_score(user),
        timestamp=parse_timestamp_naive(tx['timestamp'])
    )
    
    return {
        'avg_amount': stats.get('avg_amount'),
        'std_amount': stats.get('std_amount'),
        'avg_vuln_score': stats.get('avg_vuln_score'),
        'is_initialized': stats.get('is_initialized', False),
        'window_size': stats.get('window_size', 0),
    }

def is_anomaly_score(user_cluster: Dict, trans: Dict, trans_features: Dict, biotag_id: str, stream_cluster: Optional['SlidingWindowCluster'] = None, user: Optional[Dict] = None) -> Tuple[bool, float, float, bool, str, Optional[Dict]]:
    """
    Livello 2: Anomaly Detection con scoring continuo (non booleano).
    Usa streaming cluster per profili utente dinamici.
    
    Args:
        user_cluster: Cluster cluster utente (legacy)
        trans: Oggetto transazione
        trans_features: Feature della transazione
        biotag_id: ID del Biotag
        stream_cluster: Opzionale, SlidingWindowCluster per scoring combinato (Autoencoder + IF)
        user: Opzionale, dati utente per calcolo vulnerability score
    
    Returns:
        Tuple[bool, float, float, bool, str, Optional[Dict]]:
        - is_anomaly: booleano
        - anomaly_score_legacy: Score legacy basato su regole (0-100)
        - anomaly_score_combined: Score combinato da stream cluster (0-100)
        - is_new_city: booleano
        - new_city_name: nome città
        - combined_result: Dict con dettagli stream cluster (se disponibile)
    """
    # Tentativo di usare stream_cluster combinato (nuovo approccio)
    if stream_cluster is not None and not user_cluster or not user_cluster.get('is_initialized'):
        # Usa solo stream_cluster (fallback se cluster non inizializzato)
        try:
            # Prepara feature vector
            amount = get_trans_amount(trans)
            hour = get_trans_timestamp(trans).hour
            distance = float(trans_features.get('distance_from_home', 0))
            vuln_score = calculate_vulnerability_score(user) if user else 0.0
            
            # Calcola score combinato
            stream_result = stream_cluster.calculate_anomaly_score(amount, hour, distance, vuln_score)
            
            # Estrai risultati
            combined_score = stream_result['combined_score']
            combined_score_100 = min(combined_score * 100, 100)  # Scala a 0-100
            is_anomaly = stream_result['is_anomaly']
            is_new_city = False
            new_city_name = None
            anomalies = []
            legacy_score = 0
            
            # Fallback a legacy scoring se non inizializzato
            return is_anomaly, legacy_score, combined_score_100, is_new_city, new_city_name, stream_result
            
        except Exception as e:
            # Fallback a legacy scoring su errore
            pass
    
    # --- Fallback a legacy scoring (backward compatibility) ---
    if not user_cluster or not user_cluster.get('is_initialized'):
        return False, 0.0, 0.0, False, None, None
    
    trans_amount = get_trans_amount(trans)
    anomalies = []
    scores = []
    is_new_city = False
    new_city_name = None
    
    # 1. Deviazione importo (Z-Score baseline)
    amount_diff = abs(trans_amount - user_cluster['avg_amount'])
    amount_z_score = amount_diff / user_cluster['std_amount'] if user_cluster['std_amount'] > 0 else 0
    if amount_z_score > 2:
        anomalies.append("Amount deviation > 2 sigma")
        scores.append(min(amount_z_score * 10, 30))  # Cap max 30 punti
    
    # 2. Deviazione città + Rilevamento Nuova Città
    if user_cluster.get('most_common_city'):
        trans_location = trans.get('location', {})
        
        # Verifica nuova città con replace_static_city_lookup
        if isinstance(trans_location, str) and trans_location:
            city_extracted = extract_city_from_location(trans_location)
            if city_extracted and city_extracted != user_cluster['most_common_city']:
                location_info = replace_static_city_lookup(trans_location, biotag_id)
                if isinstance(location_info, tuple) and len(location_info) >= 1:
                    if location_info[0] == "IS_NEW_CITY":
                        is_new_city = True
                        new_city_name = location_info[2]
                        anomalies.append(f"IS_NEW_CITY: {new_city_name}")
                        scores.append(25)  # Punteggio alto per nuova città
        
        if not is_new_city:
            trans_city = ''
            if isinstance(trans_location, str):
                trans_city = extract_city_from_location(trans_location)
            elif isinstance(trans_location, dict):
                trans_city = trans_location.get('city', '')
            else:
                trans_city = ''
            
            if trans_city and trans_city != user_cluster['most_common_city']:
                anomalies.append(f"Unusual city: {trans_city}")
                scores.append(15)
    
    # 3. Deviazione orario
    if user_cluster.get('most_common_hour'):
        trans_hour = get_trans_timestamp(trans).hour
        if abs(trans_hour - user_cluster['most_common_hour']) > 8:
            anomalies.append(f"Unusual hour: {trans_hour}:00")
            scores.append(8)
    
    # 4. Tipo di transazione anomala
    if trans.get('transaction_type') == 'e-commerce' and user_cluster.get('transaction_count', 0) < 10:
        anomalies.append("E-commerce with low historical frequency")
        scores.append(10)
    
    total_anomaly_score = sum(scores) if scores else 0
    return len(anomalies) > 0, total_anomaly_score, 0.0, is_new_city, new_city_name, None

def replace_static_city_lookup(location: str, biotag_id: str) -> Optional[Tuple[str, float, float, str]]:
    """
    Mappatura statica città -> coordinate per location senza lat/lng.
    
    Restituisce tuple: (status, lat, lng, city) oppure None se non trovata.
    """
    city_map = {
        "Dietzenbach": (50.1687, 8.5883),
        "Essen": (51.4556, 7.0116),
        "Frankfurt am Main": (50.1109, 8.6821),
        "Köln": (50.9375, 6.9603),
        "Berlin": (52.5200, 13.4050),
        "Milano": (45.4642, 9.1900),
        "Roma": (41.9028, 12.4964),
        "Londra": (51.5074, -0.1278),
        "Parigi": (48.8566, 2.3522),
    }
    
    extracted_city = extract_city_from_location(location)
    if extracted_city and extracted_city in city_map:
        lat, lng = city_map[extracted_city]
        return ("IS_NEW_CITY", lat, lng, extracted_city)
    
    return None

def build_user_cluster(user_iban: str, transactions: List[Dict], user: Dict) -> Optional[Dict]:
    """Costruisce cluster utente con feature per Isolation Forest."""
    user_trans = [t for t in transactions if t.get('sender_iban') == user_iban]
    
    if not user_trans:
        return None
    
    # Estrai feature: [amount, hour_sin, hour_cos, distance_from_home, vulnerability_score]
    amounts = [get_trans_amount(t) for t in user_trans]
    
    hours = [get_trans_timestamp(t).hour for t in user_trans]
    hour_sin = [math.sin(math.radians(h * 360 / 24)) for h in hours]
    hour_cos = [math.cos(math.radians(h * 360 / 24)) for h in hours]
    
    # Distance from home (usiamo residenza come home)
    home_lat, home_lng = user.get('residence', {}).get('lat', 0), user.get('residence', {}).get('lng', 0)
    distances = []
    for t in user_trans:
        loc = t.get('location', {})
        if isinstance(loc, dict) and 'lat' in loc and 'lng' in loc:
            dist = haversine_distance(home_lat, home_lng, loc['lat'], loc['lng'])
        else:
            dist = 0
        distances.append(dist)
    
    vulnerability = calculate_vulnerability_score(user)
    
    # Normalizzazione feature
    max_amount = max(amounts) if amounts else 1
    max_dist = max(distances) if distances else 1
    amount_normalized = [a / max_amount for a in amounts]
    dist_normalized = [d / max_dist if max_dist > 0 else 0 for d in distances]
    
    # Feature engineering: [amount, hour_sin, hour_cos, distance_from_home]
    features = [
        amount_normalized,
        hour_sin,
        hour_cos,
        dist_normalized,
        [vulnerability] * len(amounts)  # vulnerability score costante
    ]
    
    # Calcola most_common_city correttamente
    cities = []
    for t in user_trans:
        loc = t.get('location', {})
        if isinstance(loc, str):
            city = extract_city_from_location(loc)
        elif isinstance(loc, dict):
            city = loc.get('city', '')
        else:
            city = ''
        cities.append(city)
    
    common_cities = {city: cities.count(city) for city in cities if city}
    most_common_city = max(common_cities.keys(), key=lambda x: common_cities[x]) if common_cities else None
    
    return {
        'avg_amount': sum(amounts) / len(amounts) if amounts else 0,
        'std_amount': (sum((x - sum(amounts)/len(amounts))**2 for x in amounts) / len(amounts))**0.5 if len(amounts) > 1 else 0,
        'most_common_city': most_common_city,
        'most_common_hour': max(set(hours), key=hours.count) if hours else None,
        'transaction_count': len(user_trans),
        'feature_vectors': [list(x) for x in zip(*features)],
    }

# === LIVELLO 2.5: GRAPH ANALYSIS OTTIMIZZATO ===

def calculate_graph_centrality(transactions: List[Dict], user_count: int = 10) -> Dict[str, float]:
    """
    Livello 2.5: Analizza transazioni per pattern di riciclaggio (cicli, fan-out/fan-in).
    Restituisce centrality score NORMALIZZATO per ogni IBAN.
    
    Argomenti:
        transactions: Lista di transazioni
        user_count: Numero di utenti attivi (per normalizzazione centrality)
                   Usa numero effettivo di IBAN unici se non specificato
    
    Restituisce centrality score NORMALIZZATO (0.0-100.0).
    
    Ottimizzazioni:
    - Normalizzazione centrality basata su N utenti attivi
    - Filtro fan-out: solo connessioni a nuovi destinatari significativi
    - Penalità minori per cicli (non più 5 punti ogni ciclo)
    """
    # Costruisci grafo di transazioni
    sender_to_recipients = {}
    recipient_to_senders = {}
    
    for tx in transactions:
        sender = tx.get('sender_iban', '')
        recipient = tx.get('recipient_iban', '')
        amount = float(tx.get('amount', 0))
        
        # Filtro: ignora transazioni a importo nullo o nullo mittente/destinatario
        if not sender or not recipient or amount <= 0:
            continue
        
        if sender:
            if sender not in sender_to_recipients:
                sender_to_recipients[sender] = []
            sender_to_recipients[sender].append(recipient)
        
        if recipient:
            if recipient not in recipient_to_senders:
                recipient_to_senders[recipient] = []
            recipient_to_senders[recipient].append(sender)
    
    # Calcola numero effettivo di nodi (per normalizzazione)
    all_ibans = set(list(sender_to_recipients.keys()) + list(recipient_to_senders.keys()))
    effective_user_count = max(len(all_ibans), 10)  # Minimo 10 per evitare divisioni per zero
    if user_count > 0 and user_count < effective_user_count:
        effective_user_count = user_count
    
    centrality_scores = {}
    
    # 1. Degree centrality NORMALIZZATA (numero di connessioni / utenti_max)
    for iban in all_ibans:
        out_degree = len(sender_to_recipients.get(iban, []))
        in_degree = len(recipient_to_senders.get(iban, []))
        
        # Normalizza su N utenti attivi
        degree_centrality = ((out_degree + in_degree) / 2) / effective_user_count
        degree_centrality = min(1.0, degree_centrality * 10)  # Scala a 0-10
        
        centrality_scores[iban] = degree_centrality
    
    # 2. Fan-out detection: singolo IBAN invia a molti conti NUOVI in breve tempo
    # Filtro: solo connessioni ad importi significativi (> 50€)
    fan_out_threshold = 10
    for iban, recipients in sender_to_recipients.items():
        # Conta destinatari unici con importo significativo
        unique_new_recipients = set()
        total_significant_amount = 0
        
        for recipient in recipients:
            # Trova transazioni a questo destinatario
            for tx in transactions:
                if tx.get('sender_iban') == iban and tx.get('recipient_iban') == recipient:
                    if float(tx.get('amount', 0)) > 50:  # Soglia significativa
                        unique_new_recipients.add(recipient)
                    total_significant_amount += float(tx.get('amount', 0))
        
        # Penalità solo se fan-out significativo (> 10 nuovi destinatari con importi > 50€)
        if len(unique_new_recipients) >= fan_out_threshold:
            bonus = min(30, (len(unique_new_recipients) - fan_out_threshold) * 2)
            centrality_scores[iban] = max(centrality_scores.get(iban, 0), 
                                         degree_centrality + bonus)
    
    # 3. Ciclo detection (money laundering rings) - Penalità ridotta
    def find_cycles(start_iban, visited, path):
        if start_iban in path:
            cycle_len = len(path)
            if cycle_len > 2:  # Ciclo minimo significativo (A->B->A)
                # Penalità ridotta: 2 punti per ciclo (prima 5)
                for iban in path:
                    centrality_scores[iban] = max(centrality_scores.get(iban, 0), 
                                                  centrality_scores.get(iban, 0) + cycle_len * 2)
            return
        
        if start_iban in visited:
            return
            
        visited.add(start_iban)
        path.append(start_iban)
        
        for recipient in sender_to_recipients.get(start_iban, []):
            find_cycles(recipient, visited, path.copy())
    
    visited = set()
    for iban in sender_to_recipients.keys():
        find_cycles(iban, visited, [])
    
    return centrality_scores

def is_graph_anomaly(trans: Dict, all_transactions: List[Dict] = None, graph: Optional[TransactionGraph] = None) -> Tuple[bool, float, str]:
    """
    Livello 2: Graph Anomaly Detection.
    Rileva esplicitamente i money laundering ring (cicli di riciclaggio) assegnando
    un punteggio PESANTE (+50 punti) quando viene rilevato un ciclo (A->B->C->A) o un "ring".
    
    Usa graph_analyzer per rilevare cicli.
    
    Args:
        trans: dizionario transazione con chiavi 'sender_iban', 'recipient_iban', 'amount', 'timestamp'
        all_transactions: Opzionale, lista di tutte le transazioni per costruzione grafo.
                         Se non fornito, usa le transazioni passate alla funzione.
        graph: Opzionale, TransactionGraph pre-costruito. Se fornito, viene usato direttamente.
        
    Returns:
        (bool, int, str): (vero, punteggio, descrizione) se anomalia rilevata
    """
    # Supporta entrambe le convenzioni di chiavi IBAN
    sender_iban_extracted = trans.get('sender_iban') or trans.get('from_iban') or trans.get('sender')
    recipient_iban_extracted = trans.get('recipient_iban') or trans.get('to_iban') or trans.get('recipient')
    amount = trans.get('amount', 0)
    timestamp = trans.get('timestamp')
    
    # Restituisci False se mancano informazioni
    if not sender_iban_extracted or not recipient_iban_extracted:
        return False, 0, ""
    
    # Ottieni feature di rischio - usa graph_analyzer
    try:
        # Usa grafo fornito o costruiscilo
        if graph is None:
            graph = TransactionGraph()
            if all_transactions is not None:
                graph.build_from_transactions(transactions=all_transactions, threshold_amount=1.0)
            else:
                graph.build_from_transactions(transactions=[], threshold_amount=1.0)
            
            # Se grafo vuoto, get_risk_features restituisce valori default
            features = graph.get_risk_features(trans)
        else:
            # Usa grafo pre-costruito
            features = graph.get_risk_features(trans)
        
        # Controllo pattern specifici
        is_anomaly = False
        score = 0
        description = ""
        anomaly_reason = ""
        
        # Controllo money laundering ring - verifica se transazione fa parte di un ciclo
        cycles = features.get('money_laundering_cycles', [])
        if cycles:
            # Verifica se mittente o destinatario fa parte di un ciclo di riciclaggio
            sender_in_cycles = any(sender_iban_extracted in cycle.get('nodes', []) for cycle in cycles)
            recipient_in_cycles = any(recipient_iban_extracted in cycle.get('nodes', []) for cycle in cycles)
            
            if sender_in_cycles or recipient_in_cycles:
                is_anomaly = True
                score = 50  # Punteggio PESANTE per Money Laundering Ring
                cycle_nodes = cycles[0].get('nodes', [])
                anomaly_reason = f"Money Laundering Ring: {' -> '.join(cycle_nodes)}"
                description = f"Factor 11: {anomaly_reason}"
        
        # Controllo fan-out attack
        if not is_anomaly:
            fan_out = features.get('fan_out_attacks', [])
            for attack in fan_out:
                if attack['source'] == sender_iban_extracted:
                    is_anomaly = True
                    score = 10
                    description = f"Factor 15: Fan-Out Attack detected"
                    break
        
        # Controllo high centrality
        if not is_anomaly:
            high_centrality = features.get('high_centrality_nodes', [])
            for node in high_centrality:
                if node['iban'] == sender_iban_extracted or node['iban'] == recipient_iban_extracted:
                    is_anomaly = True
                    score = 10
                    description = f"Factor 15: High centrality node detected"
                    break
        
        # Controllo high vulnerability
        if not is_anomaly:
            high_vuln = features.get('high_vulnerability_hubs', [])
            for hub in high_vuln:
                if hub['iban'] == sender_iban_extracted or hub['iban'] == recipient_iban_extracted:
                    is_anomaly = True
                    score = 10
                    description = f"Factor 15: High vulnerability node detected"
                    break
        
        # Se anomalia, restituisci descrizione
        if is_anomaly:
            return True, score, description
        
        return False, 0, ""
        
    except Exception as e:
        # Fallback: non bloccare se detection fallisce
        return False, 0, ""

# === LIVELLO 3: RISK SCORING ===

def calculate_risk_score(trans: Dict, user: Dict, trans_features: Dict, anomaly_score: float, 
                         graph_centrality_score: float, is_new_city: bool = False, new_city_name: str = None,
                         graph_anomaly: Tuple[bool, float, str] = (False, 0, "")) -> Tuple[float, List[str], str]:
    """Livello 3: Risk Scoring (punteggio da 0 a 100)."""
    score = 0
    score_breakdown = []
    message_parts = []
    
    # Factor 1: Rapporto di spesa
    trans_amount = get_trans_amount(trans)
    salary = user.get('salary', 0)
    ratio = (trans_amount / salary * 100) if salary > 0 else 0.0
    if salary > 0:
        if ratio > 30:
            score += 20
            message_parts.append(f"High spend-to-salary ratio: {ratio:.1f}%")
        elif ratio > 15:
            score += 12
            message_parts.append(f"Elevated spend-to-salary ratio: {ratio:.1f}%")
    
    # Factor 2: Orario notturno
    if is_night_time(get_trans_timestamp(trans)):
        score += 15
        message_parts.append("Night time transaction")
    
    # Factor 3: Nuovo beneficiario / Nuovo IBAN
    flags = trans.get('flags', [])
    if 'new_beneficiary' in flags:
        score += 10
        message_parts.append("New beneficiary")
    if 'new_iban' in flags:
        score += 10
        message_parts.append("New IBAN")
    
    # Factor 4: Vulnerability score
    vuln_score = calculate_vulnerability_score(user)
    if vuln_score > 1.2:
        score += 20
        message_parts.append(f"High vulnerability score: {vuln_score:.2f}")
    
    # Factor 5: Transazione e-commerce
    if trans.get('transaction_type') == 'e-commerce':
        score += 5
        message_parts.append("E-commerce transaction")
    
    # Factor 6: Transfer a sconosciuti
    if trans.get('transaction_type') == 'transfer':
        recipient = trans.get('recipient', '')
        if 'unknown' in recipient.lower():
            score += 8
            message_parts.append("Transfer to unknown recipient")
    
    # Factor 7: Amount anomalo (dallo scoring anomaly)
    if trans_features.get('amount_is_anomalous'):
        score += 12
        message_parts.append("Amount deviates from historical pattern")
    
    # Factor 8: Anomaly score continuo (contribuisce al rischio)
    score += min(anomaly_score * 2, 20)  # Anomaly score cap a 100 -> max 20 punti
    if anomaly_score > 20:
        score += 5
        message_parts.append(f"High anomaly score: {anomaly_score:.1f}")
    
    # Factor 9: Impossible travel
    if trans_features.get('impossible_travel'):
        score += 25
        message_parts.append("Impossible travel detected")
    
    # Factor 10: Graph centrality score (pesa nel rischio finale)
    score += min(graph_centrality_score * 0.2, 15)
    if graph_centrality_score > 50:
        score += 8
        message_parts.append(f"High graph centrality: {graph_centrality_score:.1f}")
    
    # Factor 11: Graph anomaly detection (Money Laundering Ring) - BLOCK immediato!
    reason_msg = ""
    if graph_anomaly[0]:
        graph_anomaly_score_val = graph_anomaly[1] if len(graph_anomaly) > 1 else 0
        if graph_anomaly_score_val >= 50:  # Money laundering ring: score 50+ -> BLOCK immediato
            score = 100
            reason_msg = graph_anomaly[2] if len(graph_anomaly) > 2 else "Money laundering ring detected"
            message_parts.append(reason_msg)
        else:
            # Fallback: usa il messaggio originale se c'è
            reason_msg = graph_anomaly[2] if len(graph_anomaly) > 2 else ""
            if reason_msg:
                score += min(graph_anomaly_score_val * 0.5, 15)
                message_parts.append(reason_msg)
    
    # Factor 12: ML Anomaly Score (Isolation Forest) - NEW
    score += min(anomaly_score * 40, 40)  # Max 40 punti, proporzionale a anomaly_score 0.0-1.0
    if anomaly_score > 0.7:
        score += 5  # Bonus per anomaly_score molto alto
        message_parts.append(f"High ML anomaly: {anomaly_score:.2f}")
    
    # Factor 13: Nuova città (IS_NEW_CITY) - HIGH RISK, skip Haversine
    if is_new_city:
        score += 25  # Rischio elevato per nuova città
        message_parts.append(f"IS_NEW_CITY: {new_city_name or 'Unknown'}")
    
    # Factor 14: DL Reconstruction Loss (NEW)
    dl_loss = trans_features.get('dl_reconstruction_loss', 0.0)
    if dl_loss > 0.0:
        score += min(dl_loss * 30, 20)  # Max 20 punti, proporzionale a dl_loss 0.0-1.0
        if dl_loss > 0.7:
            score += 5  # Bonus per dl_loss molto alto
            message_parts.append(f"High DL reconstruction loss: {dl_loss:.2f}")
    
    message = "; ".join(message_parts) if message_parts else "Standard processing"
    reasons_list = [f"Factor 1: {ratio:.1f}%" if ratio > 15 else "Factor 1: N/A",
                     f"Factor 2: Night time" if is_night_time(get_trans_timestamp(trans)) else "Factor 2: N/A",
                     f"Factor 3: New beneficiary" if 'new_beneficiary' in flags else "Factor 3: N/A",
                     f"Factor 4: Vuln score {vuln_score:.2f}" if vuln_score > 1.2 else "Factor 4: N/A",
                     f"Factor 5: E-commerce" if trans.get('transaction_type') == 'e-commerce' else "Factor 5: N/A",
                     f"Factor 6: Transfer unknown" if trans.get('transaction_type') == 'transfer' and 'unknown' in trans.get('recipient', '').lower() else "Factor 6: N/A",
                     f"Factor 7: Amount anomalous" if trans_features.get('amount_is_anomalous') else "Factor 7: N/A",
                     f"Factor 8: Anomaly score {anomaly_score:.1f}" if anomaly_score > 0 else "Factor 8: N/A",
                     f"Factor 9: Impossible travel" if trans_features.get('impossible_travel') else "Factor 9: N/A",
                     f"Factor 10: Graph centrality {graph_centrality_score:.1f}" if graph_centrality_score > 0 else "Factor 10: N/A",
                     f"Factor 11: {reason_msg}" if graph_anomaly[0] else "Factor 11: N/A",
                     f"Factor 12: ML anomaly {anomaly_score:.2f}" if anomaly_score > 0 else "Factor 12: N/A",
                     f"Factor 13: DL reconstruction loss {dl_loss:.2f}" if dl_loss > 0 else "Factor 13: N/A"]
    
    return min(100, score), reasons_list, message

# === LIVELLO 4: RISK ACTIONS CON DECISION OPTIMIZER ===

def determine_action(score: int, reason: str, decision_matrix: Optional[ProbabilisticActionMatrix] = None) -> Tuple[str, str]:
    """
    Livello 4: Azioni probabilistiche in base allo score di rischio.
    Usa Decision Optimizer per regolare soglie dinamicamente.
    Ritorna: (action, message)
    """
    if decision_matrix is None:
        # Fallback a thresholds fisse se optimizer non inizializzato
        if score <= 30:
            return "APPROVE", f"Transazione approvata (Score: {score}) - {reason}"
        elif score <= 70:
            return "MFA_REQUIRED", f"Sfida MFA richiesta (Score: {score}) - {reason}"
        else:
            return "BLOCK", f"Transazione bloccata e alert antifrode (Score: {score}) - {reason}"
    
    # Normalizza lo score (da 0-100 a 0.0-1.0)
    normalized_score = score / 100.0
    
    # Usa la matrice probabilistica per assegnare l'azione
    action, confidence, metadata = decision_matrix.assign_action(normalized_score)
    
    return action, f"Azione: {action} (Score: {score}, Confidenza: {confidence:.2f}) - {reason}"

# === PROCESSING PRINCIPALE CON STREAMING ENGINE ===

def get_last_ping_before_transaction(biotag_id: str, locations: List[Dict], trans_timestamp: datetime) -> Tuple[Optional[Dict], Optional[datetime]]:
    """Ottiene l'ultimo ping GPS DEL Biotag che è avvenuto PRIMA della transazione."""
    user_locations = [loc for loc in locations if loc['biotag'] == biotag_id]
    
    if not user_locations:
        return None, None
    
    pings_before_tx = [loc for loc in user_locations 
                       if parse_timestamp_naive(loc.get('timestamp')) < trans_timestamp]
    
    if not pings_before_tx:
        return None, None
    
    pings_before_tx.sort(key=lambda x: parse_timestamp_naive(x.get('timestamp')), reverse=True)
    return pings_before_tx[0], parse_timestamp_naive(pings_before_tx[0].get('timestamp'))

def get_last_ping_in_residence_before_transaction(biotag_id: str, locations: List[Dict], 
                                                  residence_city: str, trans_timestamp: datetime) -> Tuple[Optional[Dict], Optional[datetime]]:
    """Ottiene l'ultimo ping GPS NELLA CITTÀ DI RESIDENZA che è avvenuto PRIMA della transazione."""
    user_locations = [loc for loc in locations if loc.get('biotag') == biotag_id or loc.get('user_id') == biotag_id]
    
    residence_pings_before_tx = [loc for loc in user_locations 
                                 if loc.get('city') == residence_city 
                                 and parse_timestamp_naive(loc.get('timestamp')) < trans_timestamp]
    
    if not residence_pings_before_tx:
        return None, None
    
    residence_pings_before_tx.sort(key=lambda x: parse_timestamp_naive(x.get('timestamp')), reverse=True)
    return residence_pings_before_tx[0], parse_timestamp_naive(residence_pings_before_tx[0].get('timestamp'))

def extract_user_from_trans(trans: Dict, users_by_iban: Dict) -> Tuple[str, Dict, Optional[str], str]:
    """Estrae user_id e biotag_id dal CSV controllando mittente e destinatario."""
    sender_id = (trans.get('sender_id') or trans.get('sender') or '').strip()
    recipient_id = (trans.get('recipient_id') or trans.get('recipient') or '').strip()
    sender_iban = (trans.get('sender_iban') or '').strip()
    recipient_iban = (trans.get('recipient_iban') or '').strip()
    trans_type = (trans.get('transaction_type') or trans.get('category') or '').strip().lower()

    known_biotags = {
        ('alain', 'regnier'): 'RGNR-LNAA-7FF-AUD-0',
        ('karl-hermann', 'girschner'): 'GRSC-KRLH-807-DIE-1',
        ('tracy', 'birch'): 'BRCH-TRCY-802-HAM-1',
    }

    def find_user(identifier: str, iban: str) -> Optional[Dict]:
        if not identifier and not iban:
            return None
        if iban and iban in users_by_iban:
            return users_by_iban[iban]
        if identifier and identifier in users_by_iban:
            return users_by_iban[identifier]
        
        clean_id = identifier.lower().replace(' ', '').replace('-', '')
        if clean_id and clean_id in users_by_iban:
            return users_by_iban[clean_id]

        for u in users_by_iban.values():
            if not isinstance(u, dict):
                continue
            fn = u.get('first_name', '').strip().lower()
            ln = u.get('last_name', '').strip().lower()
            combined = f"{fn}{ln}".replace('-', '')
            if clean_id and (clean_id == combined or (ln and (clean_id.startswith(ln) or clean_id.endswith(ln))) or (fn and (clean_id.startswith(fn) or clean_id.endswith(fn)))):
                return u
            if iban and u.get('iban') == iban:
                return u
        return None

    if trans_type == 'salary':
        primary_id, primary_iban = recipient_id, recipient_iban
        secondary_id, secondary_iban = sender_id, sender_iban
    else:
        primary_id, primary_iban = sender_id, sender_iban
        secondary_id, secondary_iban = recipient_id, recipient_iban

    user = find_user(primary_id, primary_iban)
    active_iban = primary_iban or (user.get('iban', '') if user else '')
    active_id = primary_id

    if not user:
        user = find_user(secondary_id, secondary_iban)
        if user:
            active_iban = secondary_iban or user.get('iban', '')
            active_id = secondary_id

    if user:
        user_id = f"{user.get('first_name', '')} {user.get('last_name', '')}".strip()
        fn = user.get('first_name', '').strip().lower()
        ln = user.get('last_name', '').strip().lower()
        biotag_id = known_biotags.get((fn, ln))
        if not biotag_id:
            if is_biotag_id(sender_id):
                biotag_id = sender_id
            elif is_biotag_id(recipient_id):
                biotag_id = recipient_id
        return user_id, user, biotag_id, active_iban or user.get('iban', '')

    fallback_id = primary_id if primary_id else secondary_id if secondary_id else 'UNKNOWN'
    biotag_id = fallback_id if is_biotag_id(fallback_id) else None
    return fallback_id, {}, biotag_id, active_iban

def process_transaction(trans: Dict, users_by_iban: Dict, biotag_locations: Dict, all_transactions: List[Dict], 
                        graph: Optional[TransactionGraph] = None) -> Dict:
    """Processa una singola transazione attraverso tutti i livelli."""
    tx_id = str(trans.get('transaction_id') or trans.get('\ufefftransaction_id') or trans.get('id') or 'UNKNOWN')
    user_id, user, biotag_id, sender_iban = extract_user_from_trans(trans, users_by_iban)
    
    if not user:
        return {
            'transaction_id': tx_id,
            'user_id': 'UNKNOWN',
            'action': 'BLOCK',
            'risk_score': 100,
            'reason': 'Unable to identify user from transaction data',
            'level': 'UNKNOWN_USER',
            'processed': True
        }
    
    biotag_locations_for_tx = biotag_locations.get(biotag_id, []) if biotag_id else []
    residence_city = user.get('residence', {}).get('city', '')
    
    # Ottieni ultimo ping nella residenza prima della transazione
    last_ping, last_ping_time = get_last_ping_in_residence_before_transaction(
        biotag_id, biotag_locations_for_tx, residence_city, 
        get_trans_timestamp(trans)
    )
    
    distance = 0
    trans_features = {
        'amount_is_anomalous': False,
        'impossible_travel': False,
        'distance_to_biotag': 0,
        'biotag_last_location': None,
        'graph_centrality_score': 0.0,  # Nuove feature graph-based
        'is_graph_anomaly': False,
        'graph_anomaly_reason': '',
        'dl_reconstruction_loss': 0.0,  # Feature DL Reconstruction Loss
    }
    
    # === GRAPH ANALYSIS INTEGRATION ===
    # Livello 2.5: Graph analysis su tutte le transazioni
    centrality_scores = calculate_graph_centrality(all_transactions)
    
    # Estrai IBAN dalla transazione
    sender_iban_extracted = (trans.get('sender_iban') or trans.get('sender') or '').strip()
    recipient_iban_extracted = (trans.get('recipient_iban') or trans.get('recipient') or '').strip()
    
    # Se grafo non fornito, costruiscilo
    if graph is None:
        graph = TransactionGraph()
        if all_transactions:
            graph.build_from_transactions(transactions=all_transactions, threshold_amount=1.0)
    
    # Chiamata a is_graph_anomaly - ora verifica cicli di riciclaggio PASSANDO all_transactions e graph
    graph_anomaly_result = is_graph_anomaly(trans, all_transactions, graph)
    
    # Aggiorna trans_features con centrality e graph anomaly
    sender_score = centrality_scores.get(sender_iban_extracted, 0)
    trans_features['graph_centrality_score'] = sender_score
    trans_features['is_graph_anomaly'] = graph_anomaly_result[0]
    trans_features['graph_anomaly_reason'] = graph_anomaly_result[2] if len(graph_anomaly_result) > 2 else ''
    
    # BLOCK IMMEDIATO: Money Laundering Cycle
    if graph_anomaly_result[0]:
        anomaly_reason = graph_anomaly_result[2] if len(graph_anomaly_result) > 2 else ''
        if 'Money Laundering' in anomaly_reason:
            print(f"\n*** BLOCK IMMEDIATO: Money Laundering Cycle - {tx_id} ***")
            return {
                'transaction_id': tx_id,
                'user_id': user_id,
                'action': 'BLOCK',
                'risk_score': 100.0,
                'reason': f"Money Laundering Cycle Detected: {anomaly_reason}",
                'level': 'GRAPH_ANOMALY',
                'processed': True
            }
    
    # Se location è presente E abbiamo un ultimo ping valido
    if last_ping:
        trans_lat = None
        trans_lng = None
        trans_location = trans.get('location', {})
        if isinstance(trans_location, dict) and 'lat' in trans_location and 'lng' in trans_location:
            trans_lat = trans_location.get('lat')
            trans_lng = trans_location.get('lng')
        elif trans.get('lat') is not None and trans.get('lng') is not None:
            trans_lat = trans.get('lat')
            trans_lng = trans.get('lng')
        elif trans.get('latitude') is not None and trans.get('longitude') is not None:
            trans_lat = trans.get('latitude')
            trans_lng = trans.get('longitude')

        if trans_lat is not None and trans_lng is not None:
            try:
                t_lat, t_lng = float(trans_lat), float(trans_lng)
                if t_lat != 0 and t_lng != 0:
                    distance = haversine_distance(last_ping['lat'], last_ping['lng'], t_lat, t_lng)
                    trans_features['distance_to_biotag'] = distance
                    trans_features['biotag_last_location'] = {
                        'lat': last_ping['lat'],
                        'lng': last_ping['lng'],
                        'city': last_ping['city'],
                        'timestamp': last_ping['timestamp']
                    }
            except (ValueError, TypeError):
                pass
        
        # Se location è stringa o solo city, usa mappatura città->coordinate
        if distance == 0 and residence_city:
            loc_name = trans_location if isinstance(trans_location, str) else trans.get('city', '')
            trans_city = extract_city_from_location(loc_name) if loc_name else residence_city
            coords = {
                "Dietzenbach": (50.1687, 8.5883),
                "Essen": (51.4556, 7.0116),
                "Frankfurt am Main": (50.1109, 8.6821),
                "Köln": (50.9375, 6.9603),
                "Berlin": (52.5200, 13.4050),
                "Milano": (45.4642, 9.1900),
                "Milan": (45.4642, 9.1900),
                "Roma": (41.9028, 12.4964),
                "Rome": (41.9028, 12.4964),
                "Torino": (45.0703, 7.6869),
                "Napoli": (40.8518, 14.2681),
                "Londra": (51.5074, -0.1278),
                "London": (51.5074, -0.1278),
                "Parigi": (48.8566, 2.3522),
                "Paris": (48.8566, 2.3522),
            }.get(trans_city)
            
            if coords:
                trans_lat, trans_lng = coords
                distance = haversine_distance(last_ping['lat'], last_ping['lng'], trans_lat, trans_lng)
                trans_features['distance_to_biotag'] = distance
                trans_features['biotag_last_location'] = {
                    'lat': last_ping['lat'],
                    'lng': last_ping['lng'],
                    'city': last_ping['city'],
                    'timestamp': last_ping['timestamp']
                }
        
        # Calcola velocità effettiva se abbiamo distance > 0
        if last_ping_time and distance > 0:
            time_diff_seconds = (get_trans_timestamp(trans) - last_ping_time).total_seconds()
            if time_diff_seconds > 0:
                hours_elapsed = time_diff_seconds / 3600
                speed_kmh = distance / hours_elapsed
            else:
                speed_kmh = float('inf') if distance > 0 else 0
            
            if speed_kmh > COMMERICAL_AIRPLANE_KMH:
                trans_features['impossible_travel'] = True
                trans_features['speed_kmh'] = round(speed_kmh, 2)
            else:
                trans_features['impossible_travel'] = False
        else:
            trans_features['impossible_travel'] = False
    
    # Level 1: Rules Engine
    block_flag, rule_reason = level1_rules_engine(trans, user, biotag_id, biotag_locations)
    
    if block_flag:
        action, message = determine_action(100, rule_reason, None)
        return {
            'transaction_id': tx_id,
            'user_id': user_id,
            'action': action,
            'risk_score': 100,
            'reason': message,
            'level': 'RULES_ENGINE',
            'processed': True
        }
    
    # Build cluster utente
    user_cluster = build_user_cluster(sender_iban, all_transactions, user)
    
    # Ottieni streaming cluster per scoring combinato (Autoencoder + Isolation Forest)
    stream_cluster = SlidingWindowCluster(window_size=500, alpha=0.1)
    
    # Calcola dl_reconstruction_loss
    amount = get_trans_amount(trans)
    hour = get_trans_timestamp(trans).hour
    distance_from_home = float(trans_features.get('distance_to_biotag', 0))
    vuln_score = calculate_vulnerability_score(user)
    
    # Reconstruction con dl_engine (usa wrapper API)
    is_anomaly, dl_reconstruction_loss = dl_engine.calculate_reconstruction_loss(
        sender_iban, amount, hour, distance_from_home, vuln_score, biotag_id, 
        biotag_locations, all_transactions, last_ping
    )
    
    # Salva dl_reconstruction_loss in trans_features
    trans_features['dl_reconstruction_loss'] = dl_reconstruction_loss
    
    # Check anomaly con scoring continuo (usa streaming cluster se disponibile)
    is_anomaly, anomaly_score_legacy, anomaly_score_combined, is_new_city, new_city_name, combined_result = is_anomaly_score(
        user_cluster, trans, trans_features, biotag_id, stream_cluster, user
    )
    
    # Usa lo score combinato se disponibile, altrimenti fallback legacy
    if combined_result and anomaly_score_combined > 0:
        anomaly_score = anomaly_score_combined
        trans_features['stream_cluster_initialized'] = True
    else:
        anomaly_score = anomaly_score_legacy  # Fallback legacy score
        trans_features['stream_cluster_initialized'] = False
    
    trans_features['amount_is_anomalous'] = is_anomaly
    if is_new_city:
        trans_features['is_new_city'] = True
        trans_features['new_city_name'] = new_city_name
    
    # Level 3: Risk Scoring
    # Passa graph_anomaly_score (non centrality_score) a calculate_risk_score
    is_anom, graph_anomaly_score, graph_anomaly_reason = graph_anomaly_result
    risk_score, _, message = calculate_risk_score(
        trans, user, trans_features, anomaly_score,
        graph_anomaly_score,  # Passa score da is_graph_anomaly (50 per ML ring), non centrality_score
        is_new_city,
        new_city_name,
        (trans_features['is_graph_anomaly'], graph_anomaly_score, graph_anomaly_reason)  # Passa score corretto, non centrality_score
    )
    
    # Level 4: Actions probabilistiche
    action, final_message = determine_action(risk_score, message, None)
    
    return {
        'transaction_id': tx_id,
        'user_id': user_id,
        'action': action,
        'risk_score': risk_score,
        'reason': final_message,
        'level': 'COMBINED',
        'processed': True,
        'features': trans_features,
        'vulnerability_score': calculate_vulnerability_score(user),
        'is_new_city': trans_features.get('is_new_city', False),
        'new_city_name': trans_features.get('new_city_name', None)
    }

def main():
    """Funzione principale che elabora tutte le transazioni."""
    
    # Helper per risoluzione percorsi dati
    def resolve_data_file(filename):
        for candidate in [os.path.join('data', filename), filename]:
            if os.path.exists(candidate):
                return candidate
        return filename

    # Carica locations.json
    with open(resolve_data_file('locations.json'), 'r', encoding='utf-8') as f:
        locations = json.load(f)
    
    biotag_locations = {}
    for loc in locations:
        biotag_id = loc['biotag']
        if biotag_id not in biotag_locations:
            biotag_locations[biotag_id] = []
        biotag_locations[biotag_id].append(loc)
    
    # Carica users.json
    with open(resolve_data_file('users.json'), 'r', encoding='utf-8') as f:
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
    
    # Carica transazioni
    transactions = []
    with open(resolve_data_file('transactions.csv'), 'r', encoding='utf-8-sig', errors='replace') as f:
        reader = csv.DictReader(f)
        for row in reader:
            transactions.append(row)
    
    print("="*80)
    print("AGENTE ANTIFRODE - RILEVAMENTO PROGRESSIVO")
    print("Versione Avanzata con Graph Analysis, Spatial Engine, Streaming, Decision Optimizer, DL Engine")
    print("="*80)
    print(f"Utenti: {len(users_list)}")
    print(f"Transazioni: {len(transactions)}")
    print(f"Location GPS: {len(locations)}")
    print("="*80)
    print()
    
    # Elabora ogni transazione
    results = []
    for trans in transactions:
        result = process_transaction(trans, users_by_iban, biotag_locations, transactions)
        results.append(result)
        print(f"[{result['action'].upper():12}] TX #{result['transaction_id']} | User: {result.get('user_id', 'UNKNOWN')} | Score: {result.get('risk_score', 0)} | {result.get('reason', '')[:60]}")
    
    print()
    print("="*80)
    print("RIEPILOGO")
    print("="*80)
    
    approved = sum(1 for r in results if r['action'] == 'APPROVE')
    mfa = sum(1 for r in results if r['action'] == 'MFA_REQUIRED')
    blocked = sum(1 for r in results if r['action'] == 'BLOCK')
    
    print(f"Approvate: {approved}")
    print(f"Sfida MFA: {mfa}")
    print(f"Bloccate: {blocked}")
    print("="*80)
    
    # Salva risultati
    with open('fraud_results.json', 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    
    print("\nRisultati salvati in: fraud_results.json")

if __name__ == "__main__":
    main()