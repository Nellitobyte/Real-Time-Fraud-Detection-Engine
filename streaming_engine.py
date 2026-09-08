#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Streaming Engine - Sliding Window con EMA (Exponential Moving Average)
Gestisce database di transazioni in streaming senza saturare memoria.
Implementa incremental learning per profili utente dinamici.
Versione avanzata con: Autoencoder DL, Isolation Forest, Scoring combinato
"""

import math
from typing import Dict, List, Tuple, Optional, Generator, Any
from collections import deque
from datetime import datetime, timedelta

try:
    from sklearn.ensemble import IsolationForest
except ImportError:
    IsolationForest = None

# Import DL Engine wrapper
from dl_engine import TransactionAutoencoder


class ExponentialMovingAverage:
    """
    Media Mobile Esponenziale per aggiornamenti incrementali.
    
    Formula: EMA_new = alpha * value + (1 - alpha) * EMA_old
    
    Args:
        alpha: Fattore di smoothing (0.1-0.3 per adattamento lento, 0.5-0.7 per veloce)
    """
    
    def __init__(self, alpha: float = 0.1):
        """
        Args:
            alpha: Smoothing factor (default 0.1 = 10% peso nuovo valore)
        """
        self.alpha = alpha
        self.ema: Optional[float] = None
        self.count: int = 0
    
    def update(self, value: float) -> float:
        """
        Aggiorna EMA con nuovo valore.
        
        Args:
            value: Nuovo valore da incorporare
        
        Returns:
            Nuova EMA
        """
        if self.count == 0:
            self.ema = value
        else:
            self.ema = self.alpha * value + (1 - self.alpha) * self.ema
        self.count += 1
        return self.ema
    
    def get_value(self) -> Optional[float]:
        """Ottieni valore corrente."""
        return self.ema


class SlidingWindowCluster:
    """
    Cluster incrementale con sliding window di 1000 transazioni.
    Invece di ricalcolare tutto, aggiorna parametri con EMA.
    Implementa Isolation Forest e Autoencoder per anomaly detection in streaming.
    """
    
    def __init__(self, window_size: int = 1000, alpha: float = 0.1):
        """
        Args:
            window_size: Dimensione sliding window (default 1000)
            alpha: Smoothing per EMA (default 0.1)
        """
        self.window_size = window_size
        self.alpha = alpha
        
        # Queue FIFO per sliding window
        self.transaction_queue = deque(maxlen=window_size)
        
        # EMA per amount e vulnerability
        self.amount_ema = ExponentialMovingAverage(alpha=alpha)
        self.vuln_ema = ExponentialMovingAverage(alpha=alpha)
        
        # EMA per orario (normalizzato 0-24h)
        self.hour_ema_sin = ExponentialMovingAverage(alpha=alpha * 0.5)  # Meno smoothing per pattern temporali
        self.hour_ema_cos = ExponentialMovingAverage(alpha=alpha * 0.5)
        
        # EMA per distance_from_home
        self.distance_ema = ExponentialMovingAverage(alpha=alpha)
        
        # Running count per variance estimation
        self.sq_sum_ema: Dict[str, ExponentialMovingAverage] = {
            'amount': ExponentialMovingAverage(alpha=alpha),
            'vuln': ExponentialMovingAverage(alpha=alpha),
        }
        
        # Stats per varianza
        self.mean_amount: Optional[float] = None
        self.mean_sq_amount: Optional[float] = None
        
        # First observation for EMA initialization
        self._initialized = False
        
        # Isolation Forest per anomaly detection in streaming
        self.isolation_forest: Optional[Any] = None
        self.retrain_counter: int = 0
        self.min_samples_retrain: int = 50
        self.isolation_forest_params: Dict = {
            'contamination': 0.05,
            'random_state': 42,
            'n_estimators': 100
        }
        
        # Autoencoder DL per anomaly detection (scoring continuo)
        self.autoencoder = TransactionAutoencoder(min_samples_retrain=100, retrain_freq=100)
        self.autoencoder_retrain_freq: int = 100
    
    def add_transaction(self, amount: float, hour: float, distance: float, 
                       vuln_score: float, timestamp: datetime) -> Dict:
        """
        Aggiunge transazione e aggiorna cluster incrementalmente.
        
        Args:
            amount: Importo transazione
            hour: Ora in formato float (0-23)
            distance: Distanza da casa in km
            vuln_score: Vulnerability score utente
            timestamp: Timestamp transazione
        
        Returns:
            Stats aggiornate {avg_amount, std_amount, anomaly_probability}
        """
        # Normalizza hora (cos/sin per circadian pattern)
        hour_sin = math.sin(math.radians(hour * 15))  # 0-360 deg circle
        hour_cos = math.cos(math.radians(hour * 15))
        
        # Aggiorna queue
        self.transaction_queue.append({
            'amount': amount,
            'hour': hour,
            'distance': distance,
            'vuln_score': vuln_score,
            'timestamp': timestamp
        })
        
        # Aggiorna EMA per amount
        current_mean = self.amount_ema.get_value() if self.amount_ema.ema else amount
        self.amount_ema.update(amount)
        
        # Aggiorna EMA per vuln
        current_mean = self.vuln_ema.get_value() if self.vuln_ema.ema else vuln_score
        self.vuln_ema.update(vuln_score)
        
        # Aggiorna EMA distance
        self.distance_ema.update(distance)
        
        # Aggiorna EMA sin/cos (peso inferiore per catturare pattern)
        self.hour_ema_sin.update(hour_sin)
        self.hour_ema_cos.update(hour_cos)
        
        # Calcola varianza con running stats
        self._update_variance_stats(amount)
        
        # Inizializza se prima (sufficiente 10 transazioni)
        if not self._initialized and self.amount_ema.count >= 10:
            self._initialized = True
            avg = self.amount_ema.get_value()
            std = self._calculate_std_from_ema()
            return {
                'avg_amount': round(avg, 2) if avg else None,
                'std_amount': round(std, 2) if std else None,
                'window_size': len(self.transaction_queue),
                'anomaly_probability': 0.0
            }
        
        # Fit periodico modelli ogni min_samples_retrain transazioni
        self._maybe_fit_models()
        return self.get_cluster_stats()
    
    def _maybe_fit_models(self):
        """
        Fit periodico di Isolation Forest e Autoencoder ogni min_samples_retrain transazioni.
        """
        if self.retrain_counter >= self.min_samples_retrain:
            self.retrain_counter = 0
            
            # Fit Isolation Forest
            self.fit_isolation_forest()
            
            # Fit Autoencoder
            self.fit_autoencoder()
        else:
            self.retrain_counter += 1
    
    def _update_variance_stats(self, amount: float):
        """Aggiorna running stats per varianza con EMA."""
        if self.mean_amount is None:
            self.mean_amount = amount
            self.mean_sq_amount = amount ** 2
            return
        
        # EMA per mean
        old_mean = self.mean_amount
        self.mean_amount = self.alpha * amount + (1 - self.alpha) * old_mean
        
        # EMA per mean squared (per calcolare varianza)
        old_sq = self.mean_sq_amount
        self.mean_sq_amount = self.alpha * (amount ** 2) + (1 - self.alpha) * old_sq
    
    def _calculate_std_from_ema(self) -> Optional[float]:
        """Calcola std dev da running EMA stats."""
        if self.mean_sq_amount is None or self.mean_amount is None:
            return None
        
        variance = self.mean_sq_amount - (self.mean_amount ** 2)
        
        # Varianza non può essere negativa
        if variance < 0:
            variance = 0
        
        return math.sqrt(variance)
    
    def _extract_and_normalize_features(self) -> Optional[List[List[float]]]:
        """
        Estrae e normalizza feature dalla transaction_queue per Isolation Forest.
        
        Returns:
            Lista di feature normalizzate o None se insufficienti dati
        """
        if len(self.transaction_queue) < self.min_samples_retrain:
            return None
        
        # Estrae feature da ogni transazione nella queue
        features = []
        for item in self.transaction_queue:
            amount_norm = item['amount'] / 10000.0  # Normalizza amount a 0-1
            hour_sin = math.sin(math.radians(item['hour'] * 15))
            hour_cos = math.cos(math.radians(item['hour'] * 15))
            distance_norm = item['distance'] / 10000.0  # Normalizza distance
            vuln_score = item['vuln_score']
            
            feature_vector = [amount_norm, hour_sin, hour_cos, distance_norm, vuln_score]
            features.append(feature_vector)
        
        return features
    
    def fit_isolation_forest(self):
        """
        Addestra Isolation Forest sulla finestra corrente.
        Viene chiamato ogni min_samples_retrain nuove transazioni.
        """
        if len(self.transaction_queue) < 10:  # Minimo 10 campioni
            return
        
        features = self._extract_and_normalize_features()
        if features is None or len(features) == 0:
            return
        
        if IsolationForest is None:
            return
        
        if self.isolation_forest is None:
            self.isolation_forest = IsolationForest(**self.isolation_forest_params)
        
        self.isolation_forest.fit(features)
        self.retrain_counter = 0
    
    def fit_autoencoder(self):
        """
        Addestra Autoencoder sulla finestra corrente.
        Viene chiamato ogni min_samples_retrain nuove transazioni.
        
        Args:
            features: Feature vector per training (estratta internamente)
        """
        if len(self.transaction_queue) < 50:  # Minimo 50 campioni per autoencoder
            return
        
        features = self._extract_and_normalize_features()
        if features is None or len(features) < 50:
            return
        
        self.autoencoder.train_on_batch(features, epochs=5, batch_size=min(32, len(features)))
        self.autoencoder.retrain_counter = 0
    
    def get_cluster_stats(self) -> Dict:
        """
        Ottieni stats cluster correnti.
        
        Returns:
            {
                'avg_amount': float,
                'std_amount': float,
                'avg_vuln_score': float,
                'hour_sin': float,
                'hour_cos': float,
                'avg_distance': float,
                'window_size': int,
                'anomaly_probability': float
            }
        """
        avg_amount = self.amount_ema.get_value()
        std_amount = self._calculate_std_from_ema() if self._initialized else None
        avg_vuln = self.vuln_ema.get_value()
        avg_distance = self.distance_ema.get_value()
        
        # Calcola anomaly_probability combinando variabili
        anomaly_prob = 0.0
        if self._initialized:
            # Basato su deviation dal mean (Z-score)
            if avg_amount and std_amount:
                # Confronta ultimo valore con l'EMA corrente
                latest_value = self.transaction_queue[-1]['amount'] if self.transaction_queue else avg_amount
                amount_zscore = abs(latest_value - avg_amount) / max(std_amount, 1)
                anomaly_prob += min(amount_zscore / 3, 1.0) * 0.5
            # Basato su distance
            if avg_distance:
                anomaly_prob += min(abs(avg_distance) / 100, 1.0) * 0.3
            # Basato su vulnerability score
            if avg_vuln:
                anomaly_prob += min(avg_vuln / 2, 1.0) * 0.2
        else:
            # Inizio - anomaly probability basso
            anomaly_prob = 0.1
        
        return {
            'avg_amount': round(avg_amount, 2) if avg_amount else None,
            'std_amount': round(std_amount, 2) if std_amount else None,
            'avg_vuln_score': round(avg_vuln, 3) if avg_vuln else None,
            'hour_sin': round(self.hour_ema_sin.get_value() or 0, 4),
            'hour_cos': round(self.hour_ema_cos.get_value() or 0, 4),
            'avg_distance': round(avg_distance, 2) if avg_distance else None,
            'window_size': len(self.transaction_queue),
            'is_initialized': self._initialized,
            'anomaly_probability': round(anomaly_prob, 3)
        }
    
    def calculate_anomaly_score(self, amount: float, hour: float, 
                                distance: float, vuln_score: float) -> Dict[str, Any]:
        """
        Calcola anomaly_score per nuova transazione usando Isolation Forest e Autoencoder.
        
        Args:
            amount: Importo
            hour: Ora
            distance: Distanza da casa
            vuln_score: Vulnerability score
        
        Returns:
            Dict con:
                - combined_score: Score combinato 0.0-1.0
                - isolation_score: Score Isolation Forest
                - autoencoder_score: Score Autoencoder
                - is_anomaly: Booleano se anomalo
        """
        if not self._initialized:
            return {
                'combined_score': 0.0,
                'isolation_score': 0.0,
                'autoencoder_score': 0.0,
                'is_anomaly': False
            }
        
        # Estrai e normalizza feature per la nuova transazione
        amount_norm = amount / 10000.0  # Normalizza amount a 0-1
        hour_sin = math.sin(math.radians(hour * 15))
        hour_cos = math.cos(math.radians(hour * 15))
        distance_norm = distance / 10000.0  # Normalizza distance
        vuln_score_norm = vuln_score
        
        feature_vector = [amount_norm, hour_sin, hour_cos, distance_norm, vuln_score_norm]
        
        # Calcola score Isolation Forest
        isolation_score = self._calculate_if_score(feature_vector, amount, vuln_score, distance, hour)
        
        # Calcola score Autoencoder
        autoencoder_result = self._calculate_autoencoder_score(feature_vector)
        
        # Combina i due score
        if isolation_score is not None and autoencoder_result is not None:
            # Weighted average: 60% IF, 40% Autoencoder (IF più maturo)
            combined_score = 0.6 * isolation_score + 0.4 * autoencoder_result['score_norm']
            combined_score = max(0.0, min(1.0, combined_score))
        elif isolation_score is not None:
            combined_score = isolation_score
        elif autoencoder_result is not None:
            combined_score = autoencoder_result['score_norm']
        else:
            combined_score = 0.0
        
        # Threshold per anomalia (0.5 = soglia equilibrata)
        threshold = 0.5
        is_anomaly = combined_score > threshold
        
        return {
            'combined_score': round(combined_score, 3),
            'isolation_score': round(isolation_score, 3) if isolation_score is not None else 0.0,
            'autoencoder_score': round(autoencoder_result['score_norm'], 3) if autoencoder_result is not None else 0.0,
            'is_anomaly': is_anomaly,
            'threshold': threshold
        }
    
    def _calculate_if_score(self, feature_vector: List[float], amount: float, vuln_score: float, distance: float, hour: float) -> Optional[float]:
        """
        Calcola score Isolation Forest.
        
        Args:
            feature_vector: Vettore feature normalizzato
            amount: Importo transazione
            vuln_score: Vulnerability score
            distance: Distanza
            hour: Ora
        
        Returns:
            Score 0.0-1.0 o None
        """
        if self.isolation_forest is None:
            # Se nessun modello, usa euristica di backup
            avg_amount = self.amount_ema.get_value() or 100
            std_amount = self._calculate_std_from_ema() or 50
            avg_vuln = self.vuln_ema.get_value() or 0
            
            if std_amount and avg_amount:
                z_amount = abs(amount - avg_amount) / std_amount
            else:
                z_amount = 0
            
            score = (
                min(z_amount / 3, 1.0) * 0.4 +  # 40% weight amount deviation
                min(abs(vuln_score - avg_vuln) / 2, 1.0) * 0.3 +  # 30% vuln deviation
                min(abs(distance) / 100, 1.0) * 0.2 +  # 20% distance
                min(abs(hour - 12) / 12, 1.0) * 0.1  # 10% hour deviation
            )
            return round(min(score, 1.0), 3)
        
        # Usa decision_function del modello
        decision_scores = self.isolation_forest.decision_function([feature_vector])
        decision_score = decision_scores[0]
        
        # decision_function restituisce: negativo = anomalo, positivo = normale
        # Normalizziamo a 0-1 invertendo e scalando
        # Il range tipico è circa -threshold a +threshold
        
        # Trova min e max decision scores dai dati esistenti per normalizzazione
        try:
            all_features = self._extract_and_normalize_features()
            if all_features:
                all_decisions = self.isolation_forest.decision_function(all_features)
                min_decision = float(min(all_decisions))
                max_decision = float(max(all_decisions))
                
                if max_decision > min_decision:
                    # Normalizza a 0-1
                    normalized_score = (decision_score - min_decision) / (max_decision - min_decision)
                    # Inverti: score alto = anomalo
                    anomaly_score = 1.0 - normalized_score
                else:
                    # Degenerate caso, usa distanza da 0
                    anomaly_score = abs(decision_score) / max(abs(min_decision), abs(max_decision), 1.0)
            else:
                # Degenerate caso, usa distanza da 0
                anomaly_score = 1.0 - (decision_score / 10.0)  # Assumiamo range tipico ~0 a ~10
        except Exception:
            # Se fallisce, fallback euristico
            avg_amount = self.amount_ema.get_value() or 100
            std_amount = self._calculate_std_from_ema() or 50
            avg_vuln = self.vuln_ema.get_value() or 0
            
            if std_amount and avg_amount:
                z_amount = abs(amount - avg_amount) / std_amount
            else:
                z_amount = 0
            
            score = (
                min(z_amount / 3, 1.0) * 0.4 +
                min(abs(vuln_score - avg_vuln) / 2, 1.0) * 0.3 +
                min(abs(distance) / 100, 1.0) * 0.2 +
                min(abs(hour - 12) / 12, 1.0) * 0.1
            )
            anomaly_score = min(score, 1.0)
        
        # Clamp tra 0 e 1
        anomaly_score = max(0.0, min(1.0, anomaly_score))
        return round(anomaly_score, 3)
    
    def _calculate_autoencoder_score(self, feature_vector: List[float]) -> Optional[Dict]:
        """
        Calcola score Autoencoder.
        
        Args:
            feature_vector: Vettore feature normalizzato
        
        Returns:
            Dict con score o None
        """
        if self.autoencoder.is_trained and self.autoencoder.model is not None and self.autoencoder.scaler is not None:
            result = self.autoencoder.calculate_anomaly_score([feature_vector])
            return result
        return None
    
    def clear(self):
        """Pulisce cluster."""
        self.transaction_queue.clear()
        self.amount_ema = ExponentialMovingAverage(self.alpha)
        self.vuln_ema = ExponentialMovingAverage(self.alpha)
        self.hour_ema_sin = ExponentialMovingAverage(self.alpha * 0.5)
        self.hour_ema_cos = ExponentialMovingAverage(self.alpha * 0.5)
        self.distance_ema = ExponentialMovingAverage(self.alpha)
        self.mean_amount = None
        self.mean_sq_amount = None
        self._initialized = False
        self.isolation_forest = None
        self.training_features = []
        self.retrain_counter = 0


class KafkaMockStream:
    """
    Mock Kafka consumer per test streaming.
    Simula arrive di transazioni in batch.
    """
    
    def __init__(self, transactions: List[Dict], batch_size: int = 10):
        """
        Args:
            transactions: Lista completa transazioni
            batch_size: Dimensione batch per simulazione
        """
        self.all_transactions = transactions
        self.batch_size = batch_size
        self.current_batch = 0
    
    def stream(self) -> Generator[List[Dict], None, None]:
        """
        Generatore di batch transazioni.
        
        Yields:
            Lista di transazioni per batch
        """
        total_batches = (len(self.all_transactions) + self.batch_size - 1) // self.batch_size
        
        for i in range(total_batches):
            start = i * self.batch_size
            end = min(start + self.batch_size, len(self.all_transactions))
            batch = self.all_transactions[start:end]
            yield batch
            
            if end < len(self.all_transactions):
                # Simula delay tra batch
                self.current_batch += 1
    
    def get_remaining_count(self) -> int:
        """Restituisce transazioni rimanenti."""
        return len(self.all_transactions) - self.current_batch * self.batch_size


# Funzione per creare stream da file CSV
def create_streaming_reader(filepath: str, batch_size: int = 10) -> Generator[Dict, None, None]:
    """
    Legge CSV come stream, yielding una transazione per volta.
    
    Args:
        filepath: Percorso file CSV
        batch_size: Dimensione batch (se usi KafkaMockStream)
    
    Yields:
        Dizionario transazione
    """
    import csv
    
    with open(filepath, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            yield row


if __name__ == '__main__':
    # Test
    cluster = SlidingWindowCluster(window_size=100, alpha=0.1)
    
    # Simula transazioni
    for i in range(20):
        amount = 100 + (i % 5) * 20  # Amount tra 100-180
        hour = i % 24
        distance = (i % 3) * 50  # Distanze 0, 50, 100 km
        vuln = 0.5 + (i % 2) * 0.3
        
        stats = cluster.add_transaction(amount, hour, distance, vuln, datetime.now())
        print(f"Transazione {i+1}: stats={stats}")
    
    # Calcola anomaly score
    score = cluster.calculate_anomaly_score(500, 14, 200, 2.0)
    print(f"Anomaly score per transazione anomala: {score}")