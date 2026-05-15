#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Inizializza database Spatialite con struttura corretta.
Crea tabelle e indici R-Tree per geofencing efficiente.
"""

import sqlite3
import os

def initialize_spatial_database():
    """Inizializza database Spatialite con struttura spaziale."""
    
    db_path = os.path.join(os.path.dirname(__file__), 'spatialite.db')
    
    print("=" * 70)
    print("INIZIALIZZAZIONE DATABASE SPATIALITE")
    print("=" * 70)
    
    if not os.path.exists(db_path):
        print(f"\n⚠️  Database {db_path} non esiste, creerò un nuovo...")
        print("-" * 70)
    
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    try:
        print("\n[1/4] Inizializzazione metadati spaziali...")
        cursor.execute("SELECT InitSpatialMetaData(1)")
        print("  ✓ InitSpatialMetaData() completato")
        
        print("\n[2/4] Creazione tabella user_locations...")
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_locations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL,
                timestamp DATETIME NOT NULL,
                city TEXT,
                geom GEOMETRY(POINT, 4326)
            )
        """)
        print("  ✓ Tabella user_locations creata")
        
        print("\n[3/4] Creazione colonna geom e indici spaziali...")
        cursor.execute("SELECT AddGeometryColumn('user_locations', 'geom', 4326, 'POINT', 'XY')")
        cursor.execute("SELECT CreateSpatialIndex('user_locations', 'geom')")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_user_locations_user_id ON user_locations(user_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_user_locations_city ON user_locations(city)")
        print("  ✓ Colonna geom aggiunta")
        print("  ✓ Indice R-Tree creato")
        print("  ✓ Indici convenzionali creati")
        
        print("\n[4/4] Verifica struttura database...")
        cursor.execute("SELECT name, sql FROM sqlite_master WHERE type='table'")
        tables = cursor.fetchall()
        for table in tables:
            print(f"  Tabella: {table[0]}")
            print(f"  SQL: {table[1][:100]}...")
        
        cursor.execute("SELECT name FROM sqlite_master WHERE type='index'")
        indexes = cursor.fetchall()
        print("\nIndici:")
        for idx in indexes:
            print(f"  - {idx[0]}")
        
        cursor.execute("SELECT sqlite_version()")
        version = cursor.fetchone()[0]
        print(f"\nSQLite versione: {version}")
        
        if os.path.exists(db_path):
            file_size = os.path.getsize(db_path)
            print(f"Database size: {file_size / 1024:.1f} KB")
        
        conn.commit()
        print("\n" + "=" * 70)
        print("INIZIALIZZAZIONE COMPLETATA!")
        print("=" * 70)
        
        return True
        
    except Exception as e:
        print(f"\n⚠️  Errore: {e}")
        import traceback
        traceback.print_exc()
        conn.rollback()
        return False
        
    finally:
        conn.close()
        print(f"\nConnessione chiusa: {db_path}")

if __name__ == "__main__":
    success = initialize_spatial_database()
    import sys
    sys.exit(0 if success else 1)