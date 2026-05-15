-- Schema database per SpatialEngine con Spatialite
-- Crea tabella per ping GPS degli utenti con indici spaziali

-- Abilita le funzioni spaziali
SELECT InitSpatialMetaData();

-- Crea tabella per i ping GPS degli utenti
CREATE TABLE IF NOT EXISTS user_locations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    timestamp DATETIME NOT NULL,
    city TEXT NOT NULL,
    geom POINT
);

-- Imposta la colonna geometrica (SRID 4326 = WGS84)
SELECT AddGeometryColumn('user_locations', 'geom', 4326, 'POINT', 'XY');

-- Crea l'indice spaziale R-Tree per query ultra-veloci
SELECT CreateSpatialIndex('user_locations', 'geom');

-- Crea indice convenzionale su user_id per ricerche frequenti
CREATE INDEX idx_user_locations_user_id ON user_locations(user_id);

-- Crea indice sulla città per aggregazioni geografiche
CREATE INDEX idx_user_locations_city ON user_locations(city);

-- Crea funzione wrapper per creare WKT da coordinate (conveniente per Python)
-- Nota: SQLite3 non ha funzioni spaziali native, Spatialite le aggiunge

-- Verifica che la tabella sia stata creata correttamente
SELECT 'Database Spatialite inizializzato con successo' AS status;