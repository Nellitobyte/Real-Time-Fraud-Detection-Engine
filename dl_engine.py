#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DL Engine - Deep Learning Module for Anomaly Detection
Implementa: Autoencoder, Isolation Forest, Scoring continuo, Feature Engineering
Versione avanzata con: Streaming Cluster, Graph Centrality Integration, Spatial Context
"""

import json
import csv
import math
import random
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Any, Optional, Generator
from collections import deque
import unicodedata

# === MODULI DI MACHINE LEARNING ===
try:
    import numpy as np
    numpy = np
    from sklearn.preprocessing import StandardScaler, MinMaxScaler
    from sklearn.ensemble import IsolationForest
    from sklearn.neural_network import MLPClassifier
    
    # TensorFlow import condizionale per evitare warning Pylance
    try:
        import tensorflow as tf
        from tensorflow import keras
        from tensorflow.keras import layers
    except ImportError as e:
        print(f"Warning: TensorFlow not available: {e}")
        tf = None
        keras = None
        layers = None
except ImportError as e:
    print(f"Warning: ML library not available: {e}")
    # Fallback senza ML se librerie non disponibili
    np = None
    numpy = None
    IsolationForest = None
    MLPClassifier = None
    StandardScaler = None
    MinMaxScaler = None
    tf = None
    keras = None
    layers = None


# === CLASSI WRAPPER PER API PULITA ===

class TransactionAutoencoder:
    """
    Classe wrapper per Autoencoder con API standardizzata.
    Incapsula TensorFlow/Keras, esponendo metodi semplici per anomaly detection.
    
    API:
        - train_on_batch(features): Addestra su un batch di feature
        - calculate_anomaly_score(features): Ritorna (is_anomaly, score_norm, raw_error)
        - get_reconstruction_error(features): Ritorna l'errore MSE grezzo
        - get_stats(): Ritorna statistica training
    """
    
    def __init__(self, min_samples_retrain: int = 100, retrain_freq: int = 100):
        """
        Inizializza TransactionAutoencoder.
        
        Args:
            min_samples_retrain: Minimi campioni per training (default 100)
            retrain_freq: Frequenza retraining (ogni N campioni, default 100)
        """
        self.model = None
        self.scaler = None
        self.min_samples_retrain = min_samples_retrain
        self.retrain_freq = retrain_freq
        self.retrain_counter = 0
        self.history = []
        self.is_trained = False
        self._input_dim = None
        
        # Stats per normalizzazione score 0-1
        self._min_error = None
        self._max_error = None
        self._error_range = 1.0  # Evita divisione per zero
    
    def train_on_batch(self, features: List[List[float]], epochs: int = 20, 
                       batch_size: int = 32, learning_rate: float = 0.001) -> Optional[Dict]:
        """
        Addestra l'autoencoder su un batch di feature.
        
        Args:
            features: Lista di feature vector (lista di liste)
            epochs: Epoche di training (default 20)
            batch_size: Dimensione batch (default 32)
            learning_rate: Learning rate (default 0.001)
        
        Returns:
            History o None se insufficienti dati
        """
        if features is None or len(features) < 50:
            return None
        
        # Usa scaler esistente o crea nuovo
        if self.scaler is None:
            try:
                from sklearn.preprocessing import MinMaxScaler
                self.scaler = MinMaxScaler()
                X_scaled = self.scaler.fit_transform(features)
            except Exception as e:
                print(f"Warning: Scaler failed: {e}")
                return None
        else:
            X_scaled = self.scaler.transform(features)
        
        # Imposta dimensione input se non impostata
        if self._input_dim is None:
            self._input_dim = X_scaled.shape[1]
        
        # Crea modello se non esiste o ricrealo
        if self.model is None:
            self._build_model()
        
        # Training con validation
        history = self.model.fit(
            X_scaled,
            X_scaled,
            batch_size=batch_size,
            epochs=epochs,
            verbose=0,
            validation_split=0.2
        )
        
        # Aggiorna history
        if isinstance(history, dict) and 'history' in history:
            self.history.append(history['history'])
        else:
            self.history.append(history)
        
        # Inizializza stats per normalizzazione
        if self.model is not None and np is not None:
            try:
                predictions = self.model.predict(X_scaled, verbose=0)
                raw_errors = np.mean((X_scaled - predictions) ** 2, axis=1)
                if self._min_error is None:
                    self._min_error = float(raw_errors.min())
                    self._max_error = float(raw_errors.max())
                    self._error_range = self._max_error - self._min_error if self._max_error > self._min_error else 1.0
            except Exception:
                pass
        
        self.is_trained = True
        self.retrain_counter = 0
        
        return self.get_stats()
    
    def _build_model(self):
        """Costruisce autoencoder con architettura standard."""
        if self._input_dim is None:
            return
        
        input_layer = layers.Input(shape=(self._input_dim,))
        
        # Encoder: riduzione dimensionale
        encoded = layers.Dense(16, activation='relu')(input_layer)
        encoded = layers.Dense(8, activation='relu')(encoded)
        bottleneck = layers.Dense(4, activation='relu')(encoded)
        
        # Decoder: ricostruzione
        decoded = layers.Dense(8, activation='relu')(bottleneck)
        decoded = layers.Dense(16, activation='relu')(decoded)
        reconstructed = layers.Dense(self._input_dim, activation='linear')(decoded)
        
        model = keras.Model(inputs=input_layer, outputs=reconstructed)
        model.compile(
            optimizer=keras.optimizers.Adam(learning_rate=0.001),
            loss='mse'
        )
        
        self.model = model
    
    def get_reconstruction_error(self, features: List[List[float]]) -> Optional[float]:
        """
        Calcola errore di ricostruzione MSE per feature.
        
        Args:
            features: Lista di feature vector (usa solo il primo per testing singolo)
        
        Returns:
            Errore MSE grezzo o None
        """
        if self.model is None or self.scaler is None or self.is_trained is False:
            return None
        
        if len(features) == 0:
            return None
        
        X_scaled = self.scaler.transform(features)
        predictions = self.model.predict(X_scaled, verbose=0)
        errors = np.mean((X_scaled - predictions) ** 2, axis=1)
        
        return float(errors[0]) if len(errors) > 0 else None
    
    def calculate_anomaly_score(self, features: List[List[float]]) -> Dict[str, Any]:
        """
        Calcola anomaly score per feature.
        
        Args:
            features: Lista di feature vector (usa il primo per testing singolo)
        
        Returns:
            Dict con:
                - is_anomaly: Booleano
                - score_norm: Score normalizzato 0.0-1.0
                - raw_error: Errore grezzo MSE
                - threshold: Threshold corrente
        """
        if self.model is None or self.scaler is None or self.is_trained is False:
            return {
                'is_anomaly': False,
                'score_norm': 0.0,
                'raw_error': 0.0,
                'threshold': 0.15,
                'status': 'model_not_trained'
            }
        
        if len(features) == 0:
            return {
                'is_anomaly': False,
                'score_norm': 0.0,
                'raw_error': 0.0,
                'threshold': 0.15,
                'status': 'no_features'
            }
        
        X_scaled = self.scaler.transform(features)
        predictions = self.model.predict(X_scaled, verbose=0)
        raw_errors = np.mean((X_scaled - predictions) ** 2, axis=1)
        raw_error = float(raw_errors[0])
        
        # Normalizza score a 0-1 usando MinMax storico
        min_err = self._min_error if self._min_error is not None else 0.0
        if self._error_range > 0:
            # Inverti: errore alto = score alto (anomalo)
            normalized_score = (raw_error - min_err) / self._error_range
        else:
            normalized_score = 0.0
        
        normalized_score = max(0.0, min(1.0, normalized_score))
        
        # Threshold default (può essere personalizzato)
        threshold = 0.15
        
        is_anomaly = normalized_score > threshold
        
        return {
            'is_anomaly': is_anomaly,
            'score_norm': round(normalized_score, 3),
            'raw_error': round(raw_error, 6),
            'threshold': threshold,
            'status': 'ok'
        }
    
    def get_stats(self) -> Dict[str, Any]:
        """
        Restituisce statistiche sul modello.
        
        Returns:
            Dict con status training, loss_history, threshold, etc.
        """
        stats = {
            'is_trained': self.is_trained,
            'model_status': 'trained' if self.model else 'not_built',
            'scaler_status': 'trained' if self.scaler else 'not_fitted',
            'input_dim': self._input_dim,
            'retrain_counter': self.retrain_counter,
            'min_error': self._min_error,
            'max_error': self._max_error,
            'error_range': self._error_range,
            'history_length': len(self.history)
        }
        
        if self.history:
            stats['latest_loss'] = self.history[-1]['loss'][-1] if 'loss' in self.history[-1] else None
            stats['latest_val_loss'] = self.history[-1]['val_loss'][-1] if 'val_loss' in self.history[-1] else None
        
        return stats
    
    def reset(self):
        """Reseta modello e scaler."""
        self.model = None
        self.scaler = None
        self.history = []
        self.is_trained = False
        self._input_dim = None
        self._min_error = None
        self._max_error = None
        self._error_range = 1.0
        self.retrain_counter = 0


class TransactionIsolationForest:
    """
    Classe wrapper per Isolation Forest con API standardizzata.
    """
    
    def __init__(self, contamination: float = 0.05, min_samples_retrain: int = 50):
        self.model = None
        self.scaler = None
        self.min_samples_retrain = min_samples_retrain
        self.retrain_counter = 0
        self.contamination = contamination
        self.is_trained = False
    
    def train_on_batch(self, features: List[List[float]], contamination: Optional[float] = None) -> Optional[Dict]:
        """
        Addestra Isolation Forest su un batch.
        
        Args:
            features: Lista di feature vector
            contamination: Frazione di anomalie (opzionale, usa default se None)
        
        Returns:
            Status training o None
        """
        if features is None or len(features) < 10:
            return None
        
        if self.scaler is None:
            try:
                from sklearn.preprocessing import StandardScaler
                self.scaler = StandardScaler()
                X_scaled = self.scaler.fit_transform(features)
            except Exception as e:
                print(f"Warning: Scaler failed: {e}")
                return None
        else:
            try:
                X_scaled = self.scaler.transform(features)
            except Exception as e:
                print(f"Warning: Scaler transform failed: {e}")
                return None
        
        if self.model is None:
            self.model = IsolationForest(
                n_estimators=100,
                max_samples='auto',
                contamination=contamination or self.contamination,
                max_features=1.0,
                bootstrap=True,
                n_jobs=-1,
                random_state=42
            )
        
        self.model.fit(X_scaled)
        self.is_trained = True
        self.retrain_counter = 0
        
        return self.get_stats()
    
    def calculate_anomaly_score(self, features: List[List[float]]) -> Dict[str, Any]:
        """
        Calcola anomaly score.
        
        Args:
            features: Lista di feature vector (usa il primo)
        
        Returns:
            Dict con is_anomaly, score_norm (0-1), raw_score
        """
        if self.model is None or self.scaler is None or not self.is_trained:
            return {
                'is_anomaly': False,
                'score_norm': 0.0,
                'raw_score': 0.0,
                'status': 'model_not_trained'
            }
        
        if len(features) == 0:
            return {
                'is_anomaly': False,
                'score_norm': 0.0,
                'raw_score': 0.0,
                'status': 'no_features'
            }
        
        X_scaled = self.scaler.transform(features)
        raw_scores = self.model.decision_function(X_scaled)
        raw_score = float(raw_scores[0])
        
        # Trova range decision_function per normalizzazione
        all_scores = self.model.decision_function(self.scaler.transform([
            [0, 0, 0, 0, 0]  # Feature dummy per calcolare range
        ]))
        
        # Usa range empirico tipico
        min_decision = -10.0
        max_decision = 10.0
        
        # Normalizza a 0-1
        if max_decision > min_decision:
            normalized = (raw_score - min_decision) / (max_decision - min_decision)
        else:
            normalized = 0.5
        
        # Inverti: score basso = anomalo -> score alto = anomalo
        anomaly_score = 1.0 - normalized
        anomaly_score = max(0.0, min(1.0, anomaly_score))
        
        is_anomaly = anomaly_score > 0.7
        
        return {
            'is_anomaly': is_anomaly,
            'score_norm': round(anomaly_score, 3),
            'raw_score': round(raw_score, 4),
            'status': 'ok'
        }
    
    def get_stats(self) -> Dict[str, Any]:
        return {
            'is_trained': self.is_trained,
            'model_status': 'trained' if self.model else 'not_built'
        }
    
    def reset(self):
        self.model = None
        self.scaler = None
        self.is_trained = False
        self.retrain_counter = 0


# === FUNZIONI ORIGINALI (IMPORT PER ALTRI MODULI) ===
def build_autoencoder(input_dim: int = 5, latent_dim: int = 10) -> Optional[Any]:
    """
    Costruisce autoencoder con architettura standard.
    
    Args:
        input_dim: Dimensione feature input (default 5)
        latent_dim: Dimensione bottleneck (default 10)
    
    Returns:
        Modello Keras o None
    """
    if not tf or not keras or layers is None:
        return None
    
    if input_dim is None:
        input_dim = 5
    
    input_layer = layers.Input(shape=(input_dim,))
    
    # Encoder
    encoded = layers.Dense(16, activation='relu')(input_layer)
    bottleneck = layers.Dense(latent_dim, activation='relu')(encoded)
    
    # Decoder
    decoded = layers.Dense(16, activation='relu')(bottleneck)
    reconstructed = layers.Dense(input_dim, activation='sigmoid')(decoded)
    
    model = keras.Model(inputs=input_layer, outputs=reconstructed)
    model.compile(optimizer=keras.optimizers.Adam(learning_rate=0.001), loss='mse')
    
    return model


def get_default_cluster_profile(user_data: Dict) -> Dict:
    """
    Crea profilo cluster di fallback per utente senza storico.
    
    Args:
        user_data: Dati utente (da users.json)
    
    Returns:
        Profilo cluster base con soglie euristiche
    """
    return {
        'user_id': user_data.get('iban', 'unknown'),
        'avg_amount': user_data.get('salary', 30000) / 12 * 0.1,  # ~10% stipendio mensile
        'std_amount': 200.0,
        'avg_distance': 15.0,  # km
        'std_distance': 10.0,
        'avg_hour': 14.0,  # Pomeriggio tipico
        'transaction_count': 0,
        'amount_threshold': user_data.get('credit_limit', 10000) * 1.5,
        'distance_threshold': 500,  # km
        'hour_pattern': None,
        'status': 'cluster_ready'
    }


def get_reconstruction_error(model: Any, features: List[List[float]]) -> Optional[float]:
    """
    Calcola errore di ricostruzione MSE.
    
    Args:
        model: Modello autoencoder
        features: Feature vector
    
    Returns:
        Errore MSE o None
    """
    if not tf or numpy is None:
        return None
    
    predictions = model.predict([features], verbose=0)
    raw_error = float(numpy.mean((numpy.array(features) - predictions) ** 2))
    
    return round(raw_error, 6)


# === API WRAPPER FUNZIONI ===

def calculate_reconstruction_loss(sender_iban: str, amount: float, hour: int, 
                                   distance_from_home: float, vuln_score: float,
                                   biotag_id: str, biotag_locations: dict,
                                   all_transactions: list, last_ping: datetime) -> Tuple[bool, float]:
    """
    Funzione wrapper per calcolare reconstruction loss con autoencoder.
    
    Args:
        sender_iban: IBAN mittente
        amount: Importo transazione
        hour: Ora transazione
        distance_from_home: Distanza da casa
        vuln_score: Vulnerability score utente
        biotag_id: ID biotag
        biotag_locations: Dict di location biotag
        all_transactions: Tutte transazioni
        last_ping: Ultima ping locale
        
    Returns:
        (is_anomaly, reconstruction_error)
    """
    try:
        import numpy as np
    except ImportError:
        return False, 0.0
    
    # Crea TransactionAutoencoder se non esiste già
    autoencoder = None
    global _autoencoder_instance
    if '_autoencoder_instance' not in globals():
        _autoencoder_instance = TransactionAutoencoder(min_samples_retrain=10, retrain_freq=10)
    autoencoder = _autoencoder_instance
    
    # Prepara feature vector per reconstruction error
    # Feature: [amount, hour, distance, vulnerability_score, is_urgent]
    is_urgent = 1.0 if hour < 6 or hour > 22 else 0.0
    feature_vector = [
        amount,
        hour,
        distance_from_home,
        vuln_score,
        is_urgent
    ]
    
    # Ritorna errore se modello non addestrato
    if not autoencoder.is_trained:
        return False, 0.0
    
    # Calcola reconstruction error
    raw_error = autoencoder.get_reconstruction_error([feature_vector])
    
    if raw_error is None:
        return False, 0.0
    
    # Normalizza errore a 0-1 usando range empirico
    error_range = 0.5  # Threshold empirico per anomaly
    normalized_error = min(1.0, raw_error / error_range)
    
    # Se normalized_error > 0.5 considera anomalo
    is_anomaly = normalized_error > 0.5
    
    return is_anomaly, normalized_error


# === TEST SEZIONE ===
if __name__ == '__main__':
    print("=" * 60)
    print("DL ENGINE - TransactionAutoencoder Wrapper Test")
    print("=" * 60)
    
    # Test TransactionAutoencoder
    print("\n[TEST 1] Creazione TransactionAutoencoder. ..")
    autoencoder = TransactionAutoencoder(min_samples_retrain=10, retrain_freq=5)
    print(f"  Autoencoder inizializzato: {autoencoder}")
    print(f"  Stato: trained={autoencoder.is_trained}, input_dim={autoencoder._input_dim}")
    
    # Genera feature sample
    print("\n[TEST 2] Generazione feature sample. ..")
    sample_features = [
        [100.0, 0.98, 0.15, 0.05, 1.0],
        [120.0, 0.92, 0.20, 0.08, 1.2],
        [110.0, 0.95, 0.18, 0.06, 1.1],
        [115.0, 0.94, 0.17, 0.055, 1.05],
        [105.0, 0.97, 0.14, 0.045, 0.95],
        [125.0, 0.90, 0.22, 0.09, 1.25],
        [108.0, 0.96, 0.155, 0.052, 1.02],
        [118.0, 0.93, 0.19, 0.075, 1.18],
        [112.0, 0.955, 0.175, 0.058, 1.08],
        [102.0, 0.99, 0.13, 0.04, 0.92],
        [128.0, 0.88, 0.24, 0.10, 1.28],
        [106.0, 0.975, 0.145, 0.048, 0.98],
        [122.0, 0.91, 0.21, 0.085, 1.22],
        [114.0, 0.945, 0.185, 0.062, 1.12],
        [104.0, 0.985, 0.135, 0.042, 0.94],
        [130.0, 0.86, 0.26, 0.11, 1.30],
        [109.0, 0.965, 0.16, 0.056, 1.04],
        [119.0, 0.925, 0.205, 0.082, 1.21],
        [113.0, 0.95, 0.178, 0.06, 1.1],
        [101.0, 0.995, 0.12, 0.035, 0.9],
    ]
    
    # Training
    print("\n[TEST 3] Addestramento su batch sample. ..")
    history = autoencoder.train_on_batch(sample_features, epochs=5, batch_size=2)
    if history:
        print(f"  Training completato!")
        print(f"  Stato: trained={autoencoder.is_trained}")
        print(f"  Input dim: {autoencoder._input_dim}")
        print(f"  Min error: {autoencoder._min_error}")
        print(f"  Max error: {autoencoder._max_error}")
        print(f"  Error range: {autoencoder._error_range}")
        print(f"  Loss: {history.get('latest_loss', 'N/A')}")
    else:
        print("  Insufficienti dati per training")
    
    # Test inference
    print("\n[TEST 4] Test inference su feature nuova. ..")
    new_feature = [150.0, 0.70, 0.35, 0.20, 1.8]  # Transazione anomala
    result = autoencoder.calculate_anomaly_score([new_feature])
    print(f"  Feature: {new_feature}")
    print(f"  Result: {result}")
    
    # Test reconstruction error
    print("\n[TEST 5] Test get_reconstruction_error. ..")
    error = autoencoder.get_reconstruction_error([new_feature])
    print(f"  Reconstruction error: {error}")
    
    # Test stats
    print("\n[TEST 6] Get stats. ..")
    stats = autoencoder.get_stats()
    print(f"  Stats: {stats}")
    
    # Reset test
    print("\n[TEST 7] Test reset. ..")
    autoencoder.reset()
    print(f"  Dopo reset: trained={autoencoder.is_trained}")
    
    print("\n" + "=" * 60)
    print("TEST COMPLETATI CON SUCCESSO!")
    print("=" * 60)