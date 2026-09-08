#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Graph Analyzer - Transaction Network Analysis
Rileva pattern di riciclaggio (cicli A->B->C->A) e anomalie di rete (fan-out/fan-in).
Calcola graph_centrality_score per integrazione nel Risk Engine.
"""

import math
from typing import Dict, List, Set, Tuple, Optional
from collections import defaultdict, deque
from datetime import datetime, timedelta


class TransactionGraph:
    """
    Rappresentazione grafo delle transazioni.
    Nodi = IBAN, Archi = transazioni.
    
    Pattern rilevati:
    - Money laundering cycles (A->B->C->A)
    - Fan-out attacks (single source -> many new receivers)
    - High vulnerability hub detection
    """
    
    def __init__(self):
        self.nodes: Dict[str, Dict] = {}
        self.edges: Dict[Tuple[str, str], List[Dict]] = defaultdict(list)
        self.reverse_edges: Dict[Tuple[str, str], List[Dict]] = defaultdict(list)
        self._cached_centrality: Optional[Dict[str, Dict]] = None
        self._transactions: List[Dict] = []
    
    def add_transaction(self, trans: Dict) -> None:
        """Aggiungi transazione al grafo (streaming real-time)."""
        from_iban = trans.get('sender_iban') or trans.get('from_iban') or trans.get('sender') or ''
        to_iban = trans.get('recipient_iban') or trans.get('to_iban') or trans.get('recipient') or ''
        amount = float(trans.get('amount', trans.get('Amount', 0.0)))
        timestamp = trans.get('timestamp', trans.get('Timestamp', '2026-01-01T00:00:00'))
        user_id = trans.get('user_id', trans.get('userId', ''))
        vuln_score_raw = trans.get('vulnerability_score', trans.get('to_vulnerability_score', '0'))
        vuln_score_val = 0.0 if vuln_score_raw == '' or vuln_score_raw is None else float(vuln_score_raw)
        
        if amount < 1.0:
            return
        
        if from_iban and from_iban not in self.nodes:
            self.nodes[from_iban] = {
                'amount_total': 0.0,
                'tx_count': 0,
                'first_tx': timestamp,
                'last_tx': timestamp,
                'vuln_score': vuln_score_val
            }
        
        if to_iban and to_iban not in self.nodes:
            self.nodes[to_iban] = {
                'amount_total': 0.0,
                'tx_count': 0,
                'first_tx': timestamp,
                'last_tx': timestamp,
                'vuln_score': vuln_score_val
            }
        
        if from_iban:
            node = self.nodes[from_iban]
            if 'unique_destinations' not in node:
                node['unique_destinations'] = set()
            node['unique_destinations'].add(to_iban)
            node['amount_total'] += amount
            node['tx_count'] += 1
            node['last_tx'] = timestamp
        
        if to_iban:
            node = self.nodes[to_iban]
            if 'unique_sources' not in node:
                node['unique_sources'] = set()
            node['unique_sources'].add(from_iban)
            node['amount_total'] += amount
            node['tx_count'] += 1
            node['last_tx'] = timestamp
        
        if vuln_score_val > 0 and from_iban and to_iban:
            self.nodes[from_iban]['vuln_score'] = vuln_score_val
            self.nodes[to_iban]['vuln_score'] = vuln_score_val
        
        if from_iban and to_iban:
            edge_key = (from_iban, to_iban)
            self.edges[edge_key].append({'amount': amount, 'timestamp': timestamp, 'user_id': user_id, 'from_iban': from_iban, 'to_iban': to_iban})
            reverse_key = (to_iban, from_iban)
            self.reverse_edges[reverse_key].append({'amount': amount, 'timestamp': timestamp, 'user_id': user_id, 'from_iban': from_iban, 'to_iban': to_iban})
        
        self._transactions.append(trans)
    
    def build_from_transactions(self, transactions: List[Dict], threshold_amount: float = 1.0):
        self._transactions.clear()
        for tx in transactions:
            self.add_transaction(tx)
    
    def get_all_ibans(self) -> Set[str]:
        return set(self.nodes.keys())
    
    def get_outgoing_edges(self, iban: str) -> List[Dict]:
        result = []
        for edge_key, edge_list in self.edges.items():
            if edge_key[0] == iban:
                result.extend(edge_list)
        return result
    
    def get_incoming_edges(self, iban: str) -> List[Dict]:
        result = []
        for edge_key, edge_list in self.reverse_edges.items():
            if edge_key[0] == iban:
                result.extend(edge_list)
        return result
    
    def detect_money_laundering_cycles(self, cycle_length: int = 3, max_cycles_per_source: int = 3) -> List[Dict]:
        cycles_found = []
        visited_cycles = set()
        
        all_nodes = list(self.nodes.keys())
        for start_iban in all_nodes:
            outgoing_edges = [(key, edge_list) for key, edge_list in self.edges.items() if key[0] == start_iban]
            if not outgoing_edges:
                continue
            
            for edge_key, edge_list in outgoing_edges:
                next_iban = edge_key[1]
                stack = [(next_iban, [next_iban], {next_iban})]
                
                while stack:
                    current, path, visited = stack.pop()
                    
                    if current == start_iban and len(path) >= cycle_length:
                        cycle_key = tuple(sorted(path))
                        if cycle_key not in visited_cycles and len(path) <= 10:
                            visited_cycles.add(cycle_key)
                            edges = self._get_cycle_edges(path)
                            cycles_found.append({
                                'nodes': path,
                                'edges': edges,
                                'length': len(path),
                                'risk_score': self._calculate_cycle_risk(path)
                            })
                            continue
                    
                    for edge_key, edge_list in self.edges.items():
                        if edge_key[0] == current:
                            next_node = edge_key[1]
                            if next_node == start_iban or next_node not in visited:
                                if len(path) < 10:
                                    new_path = path + [next_node]
                                    new_visited = visited | {next_node}
                                    stack.append((next_node, new_path, new_visited))
        
        if cycles_found:
            cycles_found.sort(key=lambda c: c['risk_score'], reverse=True)
        return cycles_found[:10]
    
    def _get_cycle_edges(self, cycle_nodes: List[str]) -> List[Dict]:
        edges = []
        for i in range(len(cycle_nodes)):
            from_ib = cycle_nodes[i]
            to_ib = cycle_nodes[(i + 1) % len(cycle_nodes)]
            key = (from_ib, to_ib)
            if key in self.edges:
                edges.extend(self.edges[key])
        return edges
    
    def _calculate_cycle_risk(self, cycle_nodes: List[str]) -> float:
        total_vuln = sum(self.nodes[n].get('vuln_score', 0) for n in cycle_nodes)
        total_amount = 0.0
        edges_in_cycle = self._get_cycle_edges(cycle_nodes)
        for edge_data in edges_in_cycle:
            total_amount += edge_data.get('amount', 0)
        risk = total_vuln + min(total_amount / 1000, 5.0)
        return round(max(risk, 50.0), 2)
    
    def detect_fan_out(self, threshold_connections: int = 10, time_window_hours: int = 24, amount_threshold: float = 100.0) -> List[Dict]:
        attacks = []
        
        for iban, node_data in self.nodes.items():
            outgoing = []
            for edge_key, edge_list in self.edges.items():
                for edge in edge_list:
                    if edge_key[0] == iban and edge['amount'] >= amount_threshold:
                        outgoing.append(edge)
            
            if not outgoing:
                continue
            
            hour_groups = defaultdict(list)
            for edge in outgoing:
                try:
                    ts = datetime.fromisoformat(str(edge['timestamp']).replace('Z', '+00:00'))
                    hour_key = ts.replace(minute=0, second=0, microsecond=0)
                    hour_groups[hour_key].append(edge)
                except (ValueError, KeyError):
                    pass
            
            max_connections_in_window = 0
            max_amount_in_window = 0.0
            
            for hour_start, edges_window in hour_groups.items():
                window_edges = edges_window[:]
                unique_destinations_current = len(set(e.get('to_iban', e.get('receiver_iban', '')) for e in window_edges if e.get('to_iban') or e.get('receiver_iban')))
                current_amount = sum(e.get('amount', 0) for e in window_edges)
                
                if unique_destinations_current >= threshold_connections:
                    max_connections_in_window = max(max_connections_in_window, unique_destinations_current)
                    max_amount_in_window = max(max_amount_in_window, current_amount)
                    break
            
            if max_connections_in_window >= threshold_connections:
                risk = 1.0 + (max_connections_in_window - threshold_connections) * 0.1
                attacks.append({
                    'source': iban,
                    'connections': max_connections_in_window,
                    'total_amount': round(max_amount_in_window, 2),
                    'risk': round(risk, 2),
                    'pattern': 'fan_out'
                })
        
        return attacks
    
    def detect_fan_in(self, threshold_sources: int = 20, amount_threshold: float = 10.0) -> List[Dict]:
        targets = []
        
        for iban, node_data in self.nodes.items():
            sources = set()
            total_amount = 0.0
            
            for edge_key, edge_list in self.edges.items():
                for edge in edge_list:
                    if edge_key[1] == iban and edge['amount'] >= amount_threshold:
                        sources.add(edge_key[0])
                        total_amount += edge.get('amount', 0)
            
            if len(sources) >= threshold_sources:
                risk = min(1.0, len(sources) / threshold_sources) + (node_data.get('vuln_score', 0) / 10)
                
                targets.append({
                    'target': iban,
                    'sources': len(sources),
                    'total_amount': round(total_amount, 2),
                    'risk': round(risk, 2),
                    'pattern': 'fan_in'
                })
        
        targets.sort(key=lambda t: t['risk'], reverse=True)
        return targets[:10]
    
    def calculate_centrality_scores(self) -> Dict[str, Dict]:
        if self._cached_centrality is not None:
            return self._cached_centrality
        
        centrality = {}
        
        for iban in self.nodes:
            out_degree = sum(len(edge_list) for edge_key, edge_list in self.edges.items() if edge_key[0] == iban)
            in_degree = sum(len(edge_list) for edge_key, edge_list in self.reverse_edges.items() if edge_key[0] == iban)
            total_degree = out_degree + in_degree
            max_degree = 2 * (len(self.nodes) - 1) if len(self.nodes) > 1 else 1
            
            centrality[iban] = {
                'degree_centrality': min(1.0, total_degree / max_degree),
                'in_degree': in_degree,
                'out_degree': out_degree,
                'total_degree': total_degree
            }
        
        num_nodes = len(self.nodes)
        pages = {iban: 1.0 / num_nodes for iban in self.nodes} if num_nodes > 0 else {}
        damping = 0.85
        
        for _ in range(100):
            prev_pages = pages.copy()
            changed = False
            
            # Rank from dangling nodes (nodes with 0 outgoing transactions)
            dangling_sum = sum(prev_pages[n] for n in self.nodes if not any(k[0] == n for k, el in self.edges.items() if el))
            dangling_contrib = damping * (dangling_sum / num_nodes) if num_nodes > 0 else 0.0

            for node in pages:
                in_neighbors = []
                for edge_key, edge_list in self.edges.items():
                    if edge_key[1] == node and edge_list:
                        in_neighbors.append(edge_key[0])
                
                rank_sum = 0.0
                for n in in_neighbors:
                    total_out = sum(len(edge_list) for edge_key, edge_list in self.edges.items() if edge_key[0] == n)
                    edge_weight = len(self.edges.get((n, node), []))
                    if total_out > 0 and edge_weight > 0:
                        rank_sum += prev_pages[n] * (edge_weight / total_out)
                
                new_rank = (1.0 - damping) / num_nodes + dangling_contrib + damping * rank_sum
                if abs(new_rank - prev_pages[node]) > 0.0001:
                    changed = True
                pages[node] = new_rank
            
            if not changed:
                break
        
        for iban in centrality:
            centrality[iban]['pagerank'] = min(1.0, pages.get(iban, 0.0))
        
        self._cached_centrality = centrality
        
        return centrality
    
    def get_graph_centrality_score(self, iban: str) -> float:
        if self._cached_centrality is None:
            self.calculate_centrality_scores()
        
        return self._cached_centrality.get(iban, {}).get('degree_centrality', 0.0)
    
    def get_risk_features(self, tx: Optional[Dict] = None) -> Dict[str, List[Dict]]:
        cycles = self.detect_money_laundering_cycles()
        cycles = cycles[:3]
        fan_out = self.detect_fan_out()
        fan_in = self.detect_fan_in()
        centrality = self.calculate_centrality_scores()
        high_centrality = [
            {
                'iban': iban,
                'centrality': data['degree_centrality'],
                'pattern': 'high_centrality'
            }
            for iban, data in centrality.items()
            if data['degree_centrality'] > 0.3
        ]
        high_vuln = [
            {
                'iban': iban,
                'vulnerability_score': data['vuln_score'],
                'tx_count': data['tx_count'],
                'pattern': 'high_vulnerability'
            }
            for iban, data in self.nodes.items()
            if data['vuln_score'] > 1.0
        ]
        
        if tx:
            tx_sender = tx.get('sender_iban') or tx.get('from_iban')
            tx_recipient = tx.get('recipient_iban') or tx.get('to_iban')
            
            for cycle in cycles:
                cycle_nodes = cycle.get('nodes', [])
                if tx_sender in cycle_nodes or tx_recipient in cycle_nodes:
                    cycle['active_tx'] = tx.get('transaction_id') or tx.get('TransactionID') or tx.get('id') or ''
                    break
        
        return {
            'money_laundering_cycles': cycles,
            'fan_out_attacks': fan_out,
            'fan_in_targets': fan_in,
            'high_centrality_nodes': high_centrality,
            'high_vulnerability_hubs': high_vuln
        }
    
    def is_graph_anomaly(self, tx: Dict, centrality_scores: Dict[str, float], sender_iban: str, recipient_iban: str, all_transactions: List[Dict]) -> Tuple[bool, int, str]:
        sender_iban_extracted = tx.get('sender_iban') or tx.get('from_iban')
        recipient_iban_extracted = tx.get('recipient_iban') or tx.get('to_iban')
        amount = tx.get('amount', 0)
        timestamp = tx.get('timestamp')
        
        if not sender_iban_extracted or not recipient_iban_extracted:
            return False, 0, ""
        
        features = self.get_risk_features(tx)
        
        is_anomaly = False
        score = 0
        description = ""
        anomaly_reason = ""
        
        cycles = features.get('money_laundering_cycles', [])
        if cycles:
            sender_in_cycles = any(sender_iban in cycle.get('nodes', []) for cycle in cycles)
            recipient_in_cycles = any(recipient_iban in cycle.get('nodes', []) for cycle in cycles)
            
            if sender_in_cycles or recipient_in_cycles:
                is_anomaly = True
                score = 50
                cycle_nodes = cycles[0].get('nodes', [])
                anomaly_reason = f"Money Laundering Ring: {' -> '.join(cycle_nodes)}"
                description = f"Factor 11: {anomaly_reason}"
        
        if not is_anomaly:
            fan_out = features.get('fan_out_attacks', [])
            for attack in fan_out:
                if attack['source'] == sender_iban:
                    is_anomaly = True
                    score = 10
                    description = f"Factor 15: Fan-Out Attack detected"
                    break
        
        if not is_anomaly:
            high_centrality = features.get('high_centrality_nodes', [])
            for node in high_centrality:
                if node['iban'] == sender_iban or node['iban'] == recipient_iban:
                    is_anomaly = True
                    score = 10
                    description = f"Factor 15: High centrality node detected"
                    break
        
        if not is_anomaly:
            high_vuln = features.get('high_vulnerability_hubs', [])
            for hub in high_vuln:
                if hub['iban'] == sender_iban or hub['iban'] == recipient_iban:
                    is_anomaly = True
                    score = 10
                    description = f"Factor 15: High vulnerability node detected"
                    break
        
        if is_anomaly:
            return True, score, description
        
        return False, 0, ""
    
    def clear(self):
        self.nodes.clear()
        self.edges.clear()
        self.reverse_edges.clear()
        self._cached_centrality = None