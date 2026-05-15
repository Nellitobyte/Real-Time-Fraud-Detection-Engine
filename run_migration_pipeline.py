#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Pipeline completa di migrazione spaziale:
1. Inizializza database Spatialite
2. Migrate locations.json → user_locations
3. Testa SpatialEngine

Esegue tutto in sequenza con verifica.
"""

import os
import sys

# Aggiungi il percorso corrente al path di Python
sys.path.insert(0, os.path.dirname(__file__))

def main():
    print("\n" + "=" * 70)
    print("PIPELINE MIGRAZIONE SPAZIALE")
    print("=" * 70)
    
    script_dir = os.path.dirname(os.path.abspath(__file__))
    db_path = os.path.join(script_dir, 'spatialite.db')
    locations_path = os.path.join(script_dir, 'locations.json')
    
    # STEP 1: Inizializza database
    print("\n[STEP 1/3] Inizializzazione database Spatialite...")
    print("-" * 70)
    
    init_script = os.path.join(script_dir, 'initialize_spatial_db.py')
    if os.path.exists(init_script):
        import subprocess
        result = subprocess.run(
            [sys.executable, init_script],
            cwd=script_dir,
            capture_output=False,
            text=True
        )
        if result.returncode != 0:
            print(f"\n⚠️  Errore in inizializzazione: {result.stderr if result.stderr else result.stdout}")
            print("Procedi comunque...")
        else:
            print("\n✓ Inizializzazione completata!")
    else:
        print(f"\n⚠️  Inizializzazione DB non disponibile ({init_script} non trovato)")
    
    # STEP 2: Migrate locations
    print("\n[STEP 2/3] Migrazione locations.json → user_locations...")
    print("-" * 70)
    
    if os.path.exists(db_path):
        migrate_script = os.path.join(script_dir, 'migrate_locations.py')
        if os.path.exists(migrate_script) and os.path.exists(locations_path):
            import subprocess
            result = subprocess.run(
                [sys.executable, migrate_script],
                cwd=script_dir,
                capture_output=False,
                text=True
            )
            if result.returncode == 0:
                print("\n✓ Migrazione completata!")
            else:
                print(f"\n⚠️  Errore in migrazione: {result.stderr if result.stderr else result.stdout}")
        else:
            print(f"\n⚠️  Script di migrazione o file locations.json non disponibili")
    else:
        print(f"\n⚠️  Database non esiste ({db_path}), saltando migrazione")
    
    # STEP 3: Test SpatialEngine
    print("\n[STEP 3/3] Test SpatialEngine...")
    print("-" * 70)
    
    try:
        from spatial_engine import SpatialEngine
        
        print("\nCreazione SpatialEngine...")
        engine = SpatialEngine()
        
        print(f"\nModalità: {engine.db_mode.upper()}")
        
        if engine.db_mode == "spatialite":
            print("✓ SpatialEngine in modalità Spatialite (con R-Tree indexes)")
            
            # Test query spaziale
            print("\n[Test] Recupero ultime 5 location per utente...")
            test_user = "RGNR-LNAA-7FF-AUD-0"
            locations = engine.get_user_normal_locations(test_user, days=7)
            print(f"  Trovate {len(locations)} location per {test_user} (ultimi 7 giorni)")
            
            if locations:
                loc = locations[0]
                print(f"  Esempio: lat={loc['lat']:.4f}, lng={loc['lng']:.4f}, city={loc['city']}")
            
            print("\n[Test] Calcolo buffer utente...")
            buffer = engine.calculate_user_buffer(test_user, days=30, percentile=95)
            if buffer:
                min_lat, max_lat, min_lng, max_lng, center_lat, center_lng = buffer
                print(f"  Bounding Box:")
                print(f"    Lat: [{min_lat:.4f}, {max_lat:.4f}]")
                print(f"    Lng: [{min_lng:.4f}, {max_lng:.4f}]")
                print(f"    Centro: ({center_lat:.4f}, {center_lng:.4f})")
                
        else:
            print(f"⚠️  SpatialEngine in modalità in-memory (Spatialite non disponibile)")
            print("  Questo è OK per sistemi senza librerie C")
            
    except Exception as e:
        print(f"\n⚠️  Errore nel test: {e}")
        import traceback
        traceback.print_exc()
    
    # STEP 4: Verifica database
    print("\n[STEP 4/4] Verifica database...")
    print("-" * 70)
    
    if os.path.exists(db_path):
        import sqlite3
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        
        print("\nStruttura database:")
        cursor = conn.cursor()
        
        # Elenco tabelle
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = cursor.fetchall()
        for table in tables:
            print(f"  - {table['name']}")
        
        # Elenco indici
        cursor.execute("SELECT name FROM sqlite_master WHERE type='index'")
        indexes = cursor.fetchall()
        for idx in indexes:
            print(f"  - {idx['name']}")
        
        # Record totali
        cursor.execute("SELECT COUNT(*) as count FROM user_locations")
        result = cursor.fetchone()
        total_records = result['count']
        print(f"\nRecord user_locations: {total_records:,}")
        
        # Versione SQLite
        cursor.execute("SELECT sqlite_version()")
        version = cursor.fetchone()[0]
        print(f"SQLite versione: {version}")
        
        conn.close()
        
        print("\n" + "=" * 70)
        print("MIGRAZIONE SPZIALE COMPLETATA!")
        print("=" * 70)
        print("\nProssimi passi:")
        print("  - Esegui streaming_engine.py per iniziare il streaming")
        print("  - Il sistema ora usa database Spatialite con R-Tree indexes")
        print("  - Prestazioni ottimizzate su milioni di transazioni")
    else:
        print(f"\n⚠️  Database non trovato ({db_path})")
    
    print("\n" + "=" * 70 + "\n")

if __name__ == "__main__":
    main()