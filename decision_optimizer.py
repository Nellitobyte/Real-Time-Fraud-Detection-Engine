#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Decision Optimizer - Probabilistic Action Matrix
Sostituisce soglie fisse con distribuzione di probabilità basata su storico azioni.
Regola autonomamente soglie per minimizzare falsi positivi.
"""

import math
import random
from typing import Dict, List, Tuple, Optional
from collections import defaultdict
from datetime import datetime, timedelta


class ActionHistory:
    """
    Storico delle decisioni per apprendimento reinforcement.
    Traccia false positive, false negative, true positive, true negative.
    """
    
    def __init__(self):
        self.decisions: List[Dict] = []
        self.metrics: Dict[str, float] = {
            'total': 0,
            'true_positives': 0,
            'false_positives': 0,
            'true_negatives': 0,
            'false_negatives': 0,
        }
    
    def record_decision(self, risk_score: float, action_taken: str, 
                       actual_fraud: Optional[bool] = None,
                       timestamp: Optional[datetime] = None):
        """
        Registra decisione presa.
        
        Args:
            risk_score: Score di rischio della transazione
            action_taken: Azione presa ['BLOCK', 'MFA_REQUIRED', 'ALLOW']
            actual_fraud: Verificato successivamente se era frode
            timestamp: Timestamp decisione
        
        Note: In produzione actual_fraud verrebbe determinata in ritardo.
              Qui simuliamo con probabilità.
        """
        if timestamp is None:
            timestamp = datetime.now()
        
        # Simula ground truth con probabilità basata su risk_score
        is_fraud = False
        if actual_fraud is None:
            # Probabilità frode = 5% base + risk_score * 10%
            fraud_probability = 0.05 + risk_score * 0.10
            is_fraud = random.random() < fraud_probability
        
        decision = {
            'risk_score': risk_score,
            'action': action_taken,
            'is_fraud': is_fraud,
            'timestamp': timestamp
        }
        
        self.decisions.append(decision)
        self._update_metrics(decision)
    
    def _update_metrics(self, decision: Dict):
        """Aggiorna metriche."""
        self.metrics['total'] += 1
        
        if decision['is_fraud']:
            if decision['action'] == 'BLOCK':
                self.metrics['true_positives'] += 1
            else:
                self.metrics['false_negatives'] += 1
        else:
            if decision['action'] == 'BLOCK' or decision['action'] == 'MFA_REQUIRED':
                self.metrics['false_positives'] += 1
            else:
                self.metrics['true_negatives'] += 1
    
    def get_confusion_matrix(self) -> Dict[str, int]:
        """Restituisce matrice confusion attuale."""
        return self.metrics.copy()
    
    def calculate_precision_recall(self) -> Dict[str, float]:
        """Calcola precision e recall."""
        tp = self.metrics['true_positives']
        fp = self.metrics['false_positives']
        fn = self.metrics['false_negatives']
        tn = self.metrics['true_negatives']
        
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        
        return {
            'precision': round(precision, 3),
            'recall': round(recall, 3),
            'f1_score': round((2 * precision * recall) / (precision + recall), 3) if (precision + recall) > 0 else 0.0
        }


class ProbabilisticActionMatrix:
    """
    Action Matrix basato su distribuzione di probabilità.
    Regola soglie in base a costo funzione (minimizzare false positive senza aumentare troppo false negative).
    """
    
    # Costi funzione: False Positive costano molto più di False Negative
    FP_COST = 10  # Costo bloccare transazione legittima
    FN_COST = 1   # Costo non bloccare frode
    
    def __init__(self, action_weights: Optional[Dict[str, float]] = None):
        """
        Args:
            action_weights: Pesatura azioni default {BLOCK: 3.0, MFA_REQUIRED: 2.0, ALLOW: 0.0}
        """
        if action_weights is None:
            action_weights = {
                'BLOCK': 3.0,       # Alta soglia (minimizza FP)
                'MFA_REQUIRED': 2.0,  # Media soglia (MFA per incertezza)
                'ALLOW': 0.0        # Bassa soglia (massima confidenza frode)
            }
        
        self.action_weights = action_weights
        self.history = ActionHistory()
        self.thresholds: Dict[str, float] = {
            'BLOCK': 0.85,        # Soglia per bloccare
            'MFA_REQUIRED': 0.65, # Soglia per MFA
            'ALLOW': 0.0           # Sotto MFA
        }
        
        self.adaptation_rate = 0.1  # Quanto velocemente adattarsi al nuovo storico
        self.warmup_decisions = 100  # Decisioni minime prima di adattarsi
    
    def assign_action(self, risk_score: float) -> Tuple[str, float, Dict]:
        """
        Assegna azione basata su risk_score e distribuzione di probabilità.
        
        Args:
            risk_score: Score di rischio (0.0-1.0)
        
        Returns:
            (action, confidence, metadata)
        """
        # Basico thresholding per ora
        # In produzione, usare policy learned
        
        action = 'ALLOW'
        confidence = 1.0
        
        if risk_score >= self.thresholds['BLOCK']:
            action = 'BLOCK'
            confidence = min(1.0, risk_score)
        elif risk_score >= self.thresholds['MFA_REQUIRED']:
            action = 'MFA_REQUIRED'
            confidence = min(1.0, risk_score / self.thresholds['MFA_REQUIRED'])
        else:
            confidence = 1.0 - risk_score  # Più basso è rischio, più alta confidenza
            action = 'ALLOW'
        
        return action, confidence, self._get_metadata(risk_score, action, confidence)
    
    def _get_metadata(self, risk_score: float, action: str, confidence: float) -> Dict:
        """Ottieni metadata per decisione."""
        return {
            'risk_score': risk_score,
            'action': action,
            'confidence': confidence,
            'policy_version': 'probabilistic_v1'
        }
    
    def evaluate_decision(self, risk_score: float, action_taken: str, 
                          is_fraud: Optional[bool] = None):
        """
        Valuta decisione e aggiorna soglie.
        
        Args:
            risk_score: Score di rischio
            action_taken: Azione presa
            is_fraud: Se la transazione era frode
        """
        self.history.record_decision(risk_score, action_taken, is_fraud)
        
        # Adatta soglie se abbiamo abbastanza dati
        if len(self.history.decisions) >= self.warmup_decisions:
            self._adapt_thresholds()
    
    def _adapt_thresholds(self):
        """
        Adatta soglie basate su confusione matrix e costo funzione.
        Minimizza weighted_loss = FP_COST * FP + FN_COST * FN
        """
        metrics = self.history.get_confusion_matrix()
        
        if self.history.metrics['total'] < 50:
            return  # Non ancora abbastanza dati
        
        fp = metrics['false_positives']
        fn = metrics['false_negatives']
        total = metrics['total']
        
        # Calcola current weighted loss
        current_loss = fp * self.FP_COST + fn * self.FN_COST
        
        # Target: loss < 5% dei decisioni
        target_loss = total * 0.05
        
        # Se false positive troppo alti, alza BLOCK threshold
        if fp > total * 0.1:  # Più del 10% sono FP
            old_block_threshold = self.thresholds['BLOCK']
            
            # Alza threshold riducendo FP
            for new_threshold in [0.90, 0.92, 0.95, 0.97, 0.99]:
                # Simula con nuovo threshold
                simulated_fp = sum(1 for d in self.history.decisions 
                                  if d['risk_score'] >= new_threshold and not d['is_fraud'])
                
                if simulated_fp <= target_loss / self.FP_COST:
                    self.thresholds['BLOCK'] = new_threshold
                    self.thresholds['MFA_REQUIRED'] = min(old_block_threshold + 0.02, 0.95)
                    self._retrain_with_new_thresholds()
                    break
        
        # Se false negative troppo alti, abbassa BLOCK threshold
        elif fn > total * 0.2:  # Più del 20% sono FN
            old_mfa_threshold = self.thresholds['MFA_REQUIRED']
            
            # Abbassa MFA threshold aumentando sensibilità
            for new_mfa in [0.60, 0.55, 0.50]:
                if new_mfa >= 0.0:  # Non scendere sotto 0
                    old_block = self.thresholds['BLOCK']
                    self.thresholds['MFA_REQUIRED'] = new_mfa
                    self.thresholds['BLOCK'] = min(old_block - 0.02, 0.95)
                    
                    self._retrain_with_new_thresholds()
                    break
        
        # Ottimizza con metriche
        metrics_opt = self.history.calculate_precision_recall()
        
        if metrics_opt['f1_score'] < 0.7:
            # Se F1 basso, adatta più lentamente
            self.adaptation_rate = max(0.01, self.adaptation_rate * 0.9)
    
    def _retrain_with_new_thresholds(self):
        """Ricalibra policy con nuovi threshold."""
        # In produzione, retrainare modello con nuovi hyperparameters
        print(f"Adapted thresholds: {self.thresholds}")
    
    def get_optimal_threshold(self, target_fp_rate: float = 0.05,
                              target_fn_rate: float = 0.2) -> Dict[str, float]:
        """
        Calcola threshold ottimali data target rate.
        
        Args:
            target_fp_rate: Target rate falso positive (default 5%)
            target_fn_rate: Target rate falso negativo (default 20%)
        
        Returns:
            {BLOCK, MFA_REQUIRED, ALLOW}
        """
        # Ottimizzazione semplice basata su confusion matrix
        metrics = self.history.get_confusion_matrix()
        total = metrics['total']
        
        if total < 100:
            return self.thresholds
        
        # Calcola current rates
        current_fp = metrics['false_positives'] / total
        current_fn = metrics['false_negatives'] / total
        
        if current_fp > target_fp_rate:
            # Troppi FP, alza threshold
            self.thresholds['BLOCK'] += 0.02
            self.thresholds['MFA_REQUIRED'] += 0.015
        
        elif current_fn > target_fn_rate:
            # Troppi FN, abbassa threshold
            self.thresholds['MFA_REQUIRED'] -= 0.015
            self.thresholds['BLOCK'] -= 0.02
        
        # Clamp
        self.thresholds['BLOCK'] = min(max(self.thresholds['BLOCK'], 0.5), 0.99)
        self.thresholds['MFA_REQUIRED'] = min(max(self.thresholds['MFA_REQUIRED'], 0.1), 
                                                 self.thresholds['BLOCK'] - 0.05)
        
        return self.thresholds.copy()
    
    def get_current_metrics(self) -> Dict:
        """Ottieni metriche attuali."""
        metrics = self.history.get_confusion_matrix()
        metrics['precision'] = self.history.calculate_precision_recall()['precision']
        metrics['recall'] = self.history.calculate_precision_recall()['recall']
        metrics['weighted_loss'] = (metrics['false_positives'] * self.FP_COST + 
                                     metrics['false_negatives'] * self.FN_COST)
        
        return metrics


def simulate_adaptive_thresholding(transactions: List[Dict], 
                                   expected_fraud_rate: float = 0.05,
                                   target_fp_rate: float = 0.05) -> Dict:
    """
    Simula processo di adattamento threshold.
    
    Args:
        transactions: Lista transazioni da processare
        expected_fraud_rate: Rata attesa di frode
        target_fp_rate: Target falso positivo
    
    Returns:
        {metrics, thresholds, history}
    """
    import random
    
    matrix = ProbabilisticActionMatrix()
    matrix.warmup_decisions = max(50, len(transactions))
    
    # Simula ground truth
    for tx in transactions:
        risk_score = tx.get('risk_score', 0.3)
        
        # Simula probabilità frode
        is_fraud = random.random() < expected_fraud_rate
        
        action, _, _ = matrix.assign_action(risk_score)
        matrix.evaluate_decision(risk_score, action, is_fraud)
    
    # Ottimizza threshold
    optimal = matrix.get_optimal_threshold(target_fp_rate=target_fp_rate)
    
    return {
        'metrics': matrix.get_current_metrics(),
        'thresholds': optimal,
        'decisions_count': len(matrix.history.decisions)
    }


if __name__ == '__main__':
    # Test
    import random
    
    # Genera transazioni
    random.seed(42)
    transactions = [
        {
            'risk_score': round(random.uniform(0.0, 1.0), 3),
            'amount': random.randint(10, 5000),
            'timestamp': datetime.now()
        }
        for _ in range(200)
    ]
    
    # Simula
    result = simulate_adaptive_thresholding(transactions, 
                                            expected_fraud_rate=0.08,
                                            target_fp_rate=0.10)
    
    print(f"Thresholds ottimali: {result['thresholds']}")
    print(f"Metriche: {result['metrics']}")