#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
XAI Engine - Explainable AI Module per Sistema Antifrode

Genera spiegazioni human-readable per le decisioni dei modelli ML (Isolation Forest e Autoencoder).

Utilizza un fallback procedurale basato su Z-Score e scostamento percentuale
per calcolare quali feature contribuiscono maggiormente all'anomalia.
"""

import math
from datetime import datetime


class FraudExplainer:
    """
    Classe per spiegare le decisioni del rilevamento frodi.
    
    Utilizza un approccio matematico procedurale per calcolare
    l'impatto di ogni feature sulla decisione di anomalia.
    """
    
    # Feature rilevanti e loro scale relative (per normalizzazione)
    FEATURE_SCALES = {
        'amount': 1000.0,        # Le somme tipiche sono nell'ordine dei migliaia
        'hour': 24.0,            # L'orario va da 0-23
        'distance_to_biotag': 50000.0,  # Distanza in metri (raggio tip. 10km)
        'vuln_score': 1.0,       # Vulnerability score 0-1
        'dl_reconstruction_loss': 1.0,  # Loss normalizzato
    }
    
    # Features per tempo (da normalizzare rispetto all'orario medio utente)
    TIME_FEATURES = ['hour']
    
    # Weighting per importanza relativa nelle spiegazioni
    FEATURE_WEIGHTS = {
        'amount': 1.0,
        'hour': 0.5,
        'distance_to_biotag': 1.5,  # Distanze anomale sono molto importanti
        'vuln_score': 0.3,
        'dl_reconstruction_loss': 1.2,
    }
    
    def __init__(self):
        """Inizializza il FraudExplainer."""
        pass
    
    def calculate_deviation(self, value, avg, std):
        """
        Calcola lo scostamento di una feature.
        
        Args:
            value: Valore osservato nella transazione corrente
            avg: Media storica della feature per il cluster utente
            std: Deviazione standard della feature per il cluster utente
            
        Returns:
            (deviation_factor, deviation_description)
            
        deviation_factor: Moltiplicatore dello scostamento (1.0 = normale, >1 = alto)
        deviation_description: Descrizione testuale dello scostamento
        """
        if avg == 0 or avg is None:
            return 0.0, "N/A (nessuna baseline)"
        
        # Z-Score: quante deviazioni standard il valore è dalla media
        if std and std > 0:
            z_score = (value - avg) / std
        else:
            # Fallback se std è 0 o non definita: scostamento percentuale
            z_score = (abs(value - avg) / avg) * 100 if avg != 0 else float('inf')
        
        # Normalizza: consideriamo solo scostamenti positivi (valore > media)
        # Un valore più alto della media è più sospetto (per amount, distance)
        deviation_factor = max(0, z_score) if 'vuln_score' not in str(type(value)) else z_score
        
        # Calcola percentuale scostamento
        if avg != 0:
            pct_change = ((value - avg) / abs(avg)) * 100
        else:
            pct_change = float('inf') if value != 0 else 0
        
        # Formato descrizione
        if pct_change > 50:
            direction = "ALTAMENTE anomalo" if value > avg else "BASSAMENTE anomalo"
            description = f"{direction} (+{pct_change:.0f}% vs avg)"
        elif pct_change > 0:
            description = f"Sospetto ({pct_change:.0f}% vs avg)"
        else:
            description = "Nel range normale"
        
        return min(deviation_factor, 10.0), description  # Cap a 10 per evitare overflow
    
    def format_time_diff(self, observed_hour, avg_hour):
        """
        Formatta la differenza oraria in descrizione leggibile.
        
        Args:
            observed_hour: Ora della transazione (0-23)
            avg_hour: Media oraria dell'utente (0-23)
            
        Returns:
            Stringa descrizzente la differenza oraria
        """
        if avg_hour is None or avg_hour == 0:
            return "Ora inusuale"
        
        # Calcola differenza circolare (gestisce la notte -> giorno)
        diff = observed_hour - avg_hour
        if diff > 12:
            diff -= 24
        elif diff < -12:
            diff += 24
        
        # Formatta con ore e minuti approssimati
        if observed_hour < 6:
            time_str = f"{observed_hour:02d}:00 (notte)"
        else:
            time_str = f"{observed_hour:02d}:00"
            
        avg_time_str = f"{avg_hour:02d}:00"
        
        return f"{time_str} vs avg {avg_time_str}"
    
    def _get_time_average(self, trans_cluster_stats):
        """
        Estrae la media oraria dal cluster stats.
        
        Args:
            trans_cluster_stats: Dizionario con statistiche del cluster
            
        Returns:
            media oraria (0-23) o None
        """
        if not trans_cluster_stats:
            return None
        
        # Cerca chiave per media ora
        for key in ['avg_hour', 'mean_hour', 'average_hour']:
            if key in trans_cluster_stats:
                return float(trans_cluster_stats[key])
        
        return None
    
    def generate_explanation(self, transaction_features, user_cluster_stats):
        """
        Genera spiegazione XAI per una transazione.
        
        Args:
            transaction_features: Dizionario con feature della transazione:
                - amount: importo transazione (float)
                - hour: ora transazione (int 0-23)
                - distance_to_biotag: distanza dal biotag (float in metri)
                - vuln_score: vulnerability score (float 0-1)
                - dl_reconstruction_loss: reconstruction loss (float)
            user_cluster_stats: Dizionario con statistiche del cluster utente:
                - avg_amount: media importo
                - avg_hour: media ora
                - avg_distance: media distanza
                - std_amount: deviazione standard importo
                - std_hour: deviazione standard ora (usare 1.0 come placeholder)
                - std_distance: deviazione standard distanza
                
        Returns:
            Stringa formattata con le top anomaly drivers ordinate per impatto
        """
        explanations = []
        
        # Estrai feature dalla transazione
        amount = transaction_features.get('amount', 0)
        hour = transaction_features.get('hour', 0)
        distance = transaction_features.get('distance_to_biotag', 0)
        vuln = transaction_features.get('vuln_score', 0)
        dl_loss = transaction_features.get('dl_reconstruction_loss', 0)
        
        # Estrai medie e std dal cluster
        avg_amount = user_cluster_stats.get('avg_amount', amount) if user_cluster_stats else amount
        avg_hour = self._get_time_average(user_cluster_stats)
        avg_distance = user_cluster_stats.get('avg_distance', distance) if user_cluster_stats else distance
        std_amount = user_cluster_stats.get('std_amount', amount) if user_cluster_stats else amount
        std_distance = user_cluster_stats.get('std_distance', distance) if user_cluster_stats else distance
        std_hour = user_cluster_stats.get('std_hour', 1.0)  # Placeholder per ora (ciclica)
        
        # Calcola impatto per ogni feature
        feature_impacts = []
        
        # 1. Importo (Amount)
        impact, desc = self.calculate_deviation(amount, avg_amount, std_amount)
        if impact > 0:
            feature_impacts.append({
                'feature': 'Amount',
                'impact': impact,
                'weight': self.FEATURE_WEIGHTS.get('amount', 1.0),
                'description': desc
            })
        
        # 2. Ora (Hour) - solo se c'è una media oraria
        if avg_hour is not None:
            impact, desc = self.calculate_deviation(hour, avg_hour, std_hour)
            if impact > 0:
                feature_impacts.append({
                    'feature': 'Time',
                    'impact': impact,
                    'weight': self.FEATURE_WEIGHTS.get('hour', 0.5),
                    'description': desc
                })
        
        # 3. Distanza (Distance) - molto importante
        if distance > 0:
            impact, desc = self.calculate_deviation(distance, avg_distance, std_distance)
            if impact > 0:
                feature_impacts.append({
                    'feature': 'Distance',
                    'impact': impact,
                    'weight': self.FEATURE_WEIGHTS.get('distance_to_biotag', 1.5),
                    'description': desc
                })
        
        # 4. Vulnerability Score
        if vuln > 0:
            impact, desc = self.calculate_deviation(vuln, 0.2, 0.1)  # Baseline vuln_score tipico
            if impact > 0:
                feature_impacts.append({
                    'feature': 'Vulnerability',
                    'impact': impact,
                    'weight': self.FEATURE_WEIGHTS.get('vuln_score', 0.3),
                    'description': f"Score {vuln:.2f} (alto rischio)"
                })
        
        # 5. DL Reconstruction Loss
        if dl_loss > 0:
            impact, desc = self.calculate_deviation(dl_loss, 0.1, 0.05)  # Baseline loss tipico
            if impact > 0:
                feature_impacts.append({
                    'feature': 'DL Loss',
                    'impact': impact,
                    'weight': self.FEATURE_WEIGHTS.get('dl_reconstruction_loss', 1.2),
                    'description': f"Reconstruction loss: {dl_loss:.3f}"
                })
        
        # Ordina per impatto decrescente (impact * weight)
        feature_impacts.sort(key=lambda x: x['impact'] * x['weight'], reverse=True)
        
        # Genera stringa output
        if not feature_impacts:
            return "Nessuna anomalia rilevata - pattern normale"
        
        # Costruisci top drivers stringa
        top_drivers = ", ".join(f"{f['feature']} ({f['description']})" for f in feature_impacts[:3])
        
        explanation = f"Top anomaly drivers: {top_drivers}."
        
        return explanation


# Funzione helper per chiarezza
def explain_transaction(transaction_features, user_cluster_stats=None):
    """
    Funzione helper per spiegare una transazione.
    
    Args:
        transaction_features: Dizionario con feature della transazione
        user_cluster_stats: Opzionale. Statistiche del cluster utente.
                            Se None, usa fallback con medie globali.
                            
    Returns:
        Stringa esplicativa
    """
    explainer = FraudExplainer()
    return explainer.generate_explanation(transaction_features, user_cluster_stats)