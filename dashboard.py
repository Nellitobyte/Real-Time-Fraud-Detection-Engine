#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Dashboard Enterprise Fraud Detection System
Visualizza in tempo reale le transazioni, alert e spiegazioni XAI
"""

import streamlit as st
import json
import os
import pandas as pd
import time
from datetime import datetime
from streamlit_folium import st_folium

# Impostazioni pagina
st.set_page_config(
    page_title="Enterprise Fraud Detection System",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS per stili
st.markdown("""
    <style>
    .alert-blocked { background-color: #ff4b4b; color: white; padding: 10px; border-radius: 5px; }
    .alert-mfa { background-color: #ffb700; color: black; padding: 10px; border-radius: 5px; }
    .alert-approve { background-color: #28a745; color: white; padding: 10px; border-radius: 5px; }
    .metric-card { background-color: #f0f2f6; padding: 15px; border-radius: 10px; }
    .header-title { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 20px; border-radius: 10px; margin-bottom: 20px; }
    </style>
""", unsafe_allow_html=True)

# Caricamento dati dashboard
def load_dashboard_data():
    """Carica i dati dal file live_dashboard_data.json"""
    script_dir = os.path.dirname(os.path.abspath(__file__)) if '__file__' in globals() else '.'
    candidates = [
        os.path.join(script_dir, 'live_dashboard_data.json'),
        os.path.join(script_dir, 'data', 'live_dashboard_data.json'),
        'live_dashboard_data.json',
        'data/live_dashboard_data.json'
    ]
    for path in candidates:
        if os.path.exists(path):
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                return data.get('data', [])
            except Exception:
                pass
    return []

def load_metrics():
    """Calcola metriche aggregate dai dati"""
    data = load_dashboard_data()
    if not data:
        return {
            'total_transactions': 0,
            'approved': 0,
            'blocked': 0,
            'mfa_required': 0,
            'fraud_rate': 0.0
        }
    
    approved = sum(1 for d in data if d['action'] == 'APPROVE')
    blocked = sum(1 for d in data if d['action'] == 'BLOCK')
    mfa_required = sum(1 for d in data if d['action'] == 'MFA_REQUIRED')
    total = len(data)
    fraud_rate = (blocked / total * 100) if total > 0 else 0.0
    
    return {
        'total_transactions': total,
        'approved': approved,
        'blocked': blocked,
        'mfa_required': mfa_required,
        'fraud_rate': fraud_rate
    }

# Header con metriche
st.markdown('<div class="header-title">', unsafe_allow_html=True)
st.markdown('<h1 style="text-align:center; margin:0;">Enterprise Fraud Detection System</h1>', unsafe_allow_html=True)
st.markdown('</div>', unsafe_allow_html=True)

col1, col2, col3, col4, col5 = st.columns(5)

metrics = load_metrics()

with col1:
    st.metric(label="Totale Transazioni", value=metrics['total_transactions'])

with col2:
    st.metric(label="Approvate", value=metrics['approved'])

with col3:
    st.metric(label="Bloccate", value=metrics['blocked'])

with col4:
    st.metric(label="MFA Required", value=metrics['mfa_required'])

with col5:
    st.metric(label="Tasso Frode", value=f"{metrics['fraud_rate']:.2f}%", delta="Rilevamento attivo")

# Mappa Spaziale con Folium
st.subheader("Mappa delle Transazioni in Tempo Reale")

# Ottieni transazioni recenti per la mappa
data = load_dashboard_data()
recent_transactions = data[-20:]  # Ultimi 20 punti

# Preparazione dati per Folium
map_data = []
for tx in data:
    lat = float(tx.get('latitude', 0))
    lng = float(tx.get('longitude', 0))
    if lat != 0 and lng != 0:  # Salta punti nulli
        action = tx.get('action', '')
        if action == 'BLOCK':
            color = 'red'
        elif action == 'MFA_REQUIRED':
            color = 'orange'
        else:
            color = 'green'
        map_data.append({
            'lat': lat,
            'lng': lng,
            'color': color,
            'risk_score': float(tx.get('risk_score', 0)),
            'transaction_id': str(tx.get('transaction_id', 'N/A'))
        })

if map_data:
    # Calcola centro mappa
    lats = [d['lat'] for d in map_data]
    lons = [d['lng'] for d in map_data]
    center_lat = sum(lats) / len(lats)
    center_lng = sum(lons) / len(lons)
    
    # Importiamo Folium
    try:
        from folium import Map, Circle
        import streamlit_folium
        
        # Crea mappa
        m = Map(location=[center_lat, center_lng], zoom_start=6)
        
        # Aggiungi cerchi per ogni transazione
        for point in map_data:
            color_marker = point['color']
            tx_id = point.get('transaction_id', 'N/A')
            score = point.get('risk_score', 0)
            if color_marker == 'red':
                popup_text = f"[{tx_id}] BLOCKED | Score: {score:.3f}"
            elif color_marker == 'orange':
                popup_text = f"[{tx_id}] MFA REQUIRED | Score: {score:.3f}"
            else:
                popup_text = f"[{tx_id}] APPROVED | Score: {score:.3f}"
            
            circle = Circle(
                location=[point['lat'], point['lng']],
                radius=5000,
                color=color_marker,
                fill_color=color_marker,
                fill_opacity=0.3,
                popup=popup_text
            )
            m.add_child(circle)
        
        # Rendering in Streamlit - FIX APPLICATO: usare st_folium invece di st.html(m.to_html())
        st_folium(m, width=1000, height=600, returned_objects=[])
        
    except ImportError:
        st.warning("[WARNING] Folium non trovato. Installa: pip install folium streamlit-folium")
    except Exception as e:
        st.error(f"Errore mappa: {str(e)}")
else:
    st.info("Nessuna transazione geografica ancora registrata. Avvia run_streaming.py per popolare i dati.")

# Feed Alert Real-time con XAI
st.subheader("Feed Alert Real-time (XAI)")

if data:
    # Ordina per timestamp decrescente
    data_sorted = sorted(data, key=lambda x: x.get('timestamp', ''), reverse=True)
    recent_alerts = [tx for tx in data_sorted if tx.get('action') in ('BLOCK', 'MFA_REQUIRED')]
    
    if recent_alerts:
        # Crea dataframe con campi garantiti
        alerts_records = []
        for tx in recent_alerts:
            alerts_records.append({
                'ID Transazione': tx.get('transaction_id', 'N/A'),
                'Azione': tx.get('action', 'N/A'),
                'Risk Score': float(tx.get('risk_score', 0)),
                'Spiegazione XAI': tx.get('xai_explanation', 'N/A'),
                'Orario': tx.get('timestamp', 'N/A')
            })
        alerts_df = pd.DataFrame(alerts_records)
        
        # Formatta colonne
        alerts_df['Azione'] = alerts_df['Azione'].apply(lambda x: 
            '<span style="color:red">' + x + '</span>' if x == 'BLOCK' else
            '<span style="color:orange">' + x + '</span>' if x == 'MFA_REQUIRED' else
            '<span style="color:green">' + x + '</span>')
        alerts_df['Risk Score'] = alerts_df['Risk Score'].apply(lambda x: f'<b>{x:.3f}</b>')
        alerts_df['Spiegazione XAI'] = alerts_df['Spiegazione XAI'].apply(
            lambda x: f'<i><b>{x}</b></i>' if x else 'N/A'
        )
        
        # FIX APPLICATO: usare st.markdown con escape=False per renderizzare HTML
        st.markdown(alerts_df.to_html(escape=False, index=False), unsafe_allow_html=True)
    else:
        st.info("Nessuna transazione bloccata o con MFA richiesta. Tutti i pagamenti sono legittimi.")
else:
    st.info("Inizia il sistema antifrode eseguendo: python run_streaming.py")
    st.info("La dashboard visualizzerà in tempo reale le transazioni elaborate.")

# Footer
st.caption(f"Aggiornato: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | Dati: {len(load_dashboard_data())} transazioni totali")

# Auto-refresh: attende 2 secondi e ricarica la pagina
time.sleep(2)
st.rerun()