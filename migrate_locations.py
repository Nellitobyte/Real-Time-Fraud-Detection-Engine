#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Migrazione locations.json -> user_locations (Spatialite)
Carica tutte le location GPS nello storage spaziale.
"""

import sys
import json
import sqlite3
import os
import logging

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8')

# Configura logging
logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
logger = logging.getLogger(__name__)


def migrate_locations_to_spatialite():
    """Migra locations.json nel database Spatialite."""
    
    script_dir = os.path.dirname(os.path.abspath(__file__))
    db_path = os.path.join(script_dir, 'spatialite.db')
    locations_path = os.path.join(script_dir, 'locations.json')
    if not os.path.exists(locations_path):
        candidate = os.path.join(script_dir, 'data', 'locations.json')
        if os.path.exists(candidate):
            locations_path = candidate
    
    if not os.path.exists(db_path):
        print(f"\n[WARNING] Database {db_path} non esiste")
        print("Esegui prima initialize_spatial_db.py")
        return False
    
    if not os.path.exists(locations_path):
        print(f"\n[WARNING] locations.json non trovato in: {locations_path}")
        return False
    
    print("\n" + "=" * 70)
    print("MIGRAZIONE locations.json -> user_locations (Spatialite)")
    print("=" * 70)
    
    # Leggi locations.json
    try:
        with open(locations_path, 'r', encoding='utf-8') as f:
            locations = json.load(f)
        print(f"\n[OK] Letti {len(locations)} record da locations.json")
    except Exception as e:
        print(f"\n[ERROR] Errore nella lettura di locations.json: {e}")
        return False
    
    # Connetti al database
    try:
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        
        # Controlla se tabelle esistono
        cursor.execute("""
            SELECT name FROM sqlite_master 
            WHERE type='table' AND name='user_locations'
        """)
        if not cursor.fetchone():
            print("\n[WARNING] Tabella user_locations non esiste")
            print("Esegui prima initialize_spatial_db.py")
            conn.close()
            return False
        
        # Conta record esistenti
        cursor.execute("SELECT COUNT(*) FROM user_locations")
        existing_count = cursor.fetchone()[0]
        
        if existing_count == 0:
            print(f"\nDatabase vuoto, migrerò {len(locations)} record...")
            
            # Inserisci tutti in batch
            insert_query = """
                INSERT OR REPLACE INTO user_locations 
                (user_id, timestamp, city, geom)
                VALUES (?, ?, ?, ?)
            """
            
            inserted = 0
            for loc in locations:
                user_id = loc.get('biotag', loc.get('user_id', ''))
                timestamp = loc.get('timestamp', '')
                city = loc.get('city', '')
                lat = float(loc['lat'])
                lng = float(loc['lng'])
                # Usa ST_GeomFromText per creare geometria WKT
                geom = f"POINT({lng} {lat})"
                
                cursor.execute(insert_query, (user_id, timestamp, city, geom))
                inserted += 1
            
            conn.commit()
            print(f"\n[OK] Inseriti {inserted} record nel database")
            
        else:
            print(f"\nDatabase già popolato con {existing_count:,} record")
            print("Migrazione non necessaria (i dati sono già nel DB)")
        
        # Verifica finale
        cursor.execute("SELECT COUNT(*) FROM user_locations")
        total = cursor.fetchone()[0]
        print(f"\nRecord totali nel database: {total:,}")
        
        # Mostro esempi per user_id
        cursor.execute("""
            SELECT user_id, COUNT(*) as count, 
                   MIN(timestamp) as first, MAX(timestamp) as last
            FROM user_locations 
            GROUP BY user_id 
            ORDER BY count DESC
            LIMIT 5
        """)
        
        print("\nTop 5 utenti per numero di location:")
        for row in cursor.fetchall():
            print(f"  {row[0]}: {row[1]:,} location")
        
        cursor.execute("SELECT sqlite_version()")
        version = cursor.fetchone()[0]
        print(f"\nSQLite versione: {version}")
        
        conn.close()
        
        print("\n" + "=" * 70)
        print("MIGRAZIONE COMPLETATA!")
        print("=" * 70)
        
        return True
        
    except Exception as e:
        print(f"\n[ERROR] Errore durante la migrazione: {e}")
        import traceback
        traceback.print_exc()
        conn.rollback()
        return False


if __name__ == "__main__":
    success = migrate_locations_to_spatialite()
    import sys
    sys.exit(0 if success else 1)