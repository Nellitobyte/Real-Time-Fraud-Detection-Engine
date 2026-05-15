#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Spatial Engine - DB Spatialite con Fallback In-Memory
"""

import math
import unicodedata
import sqlite3
import json
import os
import logging
from typing import Dict, List, Tuple, Optional
from datetime import datetime, timedelta
from collections import deque

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
logger = logging.getLogger(__name__)


class SpatialEngine:
    EARTH_RADIUS_KM = 6371.0
    DB_PATH = "spatialite.db"
    LOCATIONS_FILE = "locations.json"
    
    def __init__(self, default_buffer_radius_km: float = 50.0, db_path: Optional[str] = None):
        self.default_buffer_radius_km = default_buffer_radius_km
        self.db_path = db_path or SpatialEngine.DB_PATH
        self.db_mode = "memory"
        self._spatialite_available = False
        self._init_database()
        self._in_memory_mode = self.db_mode == "memory"
        self.spatial_index = {} if self._in_memory_mode else None
        self.city_buffers = {} if self._in_memory_mode else None
        logger.info(f"SpatialEngine initialized - Mode: {self.db_mode.upper()}")
    
    def _init_database(self) -> None:
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute("SELECT InitSpatialMetaData()")
            conn.commit()
            logger.info("Spatialite InitSpatialMetaData: OK")
            
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS user_locations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id TEXT NOT NULL,
                    timestamp DATETIME NOT NULL,
                    city TEXT NOT NULL,
                    geom POINT
                )
            """)
            conn.commit()
            
            try:
                cursor.execute("SELECT AddGeometryColumn('user_locations', 'geom', 4326, 'POINT', 'XY')")
                conn.commit()
                logger.info("Spatialite AddGeometryColumn: OK")
            except sqlite3.OperationalError as e:
                logger.warning(f"AddGeometryColumn non disponibile: {e}")
            
            try:
                cursor.execute("SELECT CreateSpatialIndex('user_locations', 'geom')")
                conn.commit()
                logger.info("Spatialite CreateSpatialIndex: OK - R-Tree creato")
                self._spatialite_available = True
            except sqlite3.OperationalError as e:
                logger.warning(f"CreateSpatialIndex non disponibile: {e}")
                self._spatialite_available = False
            
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_user_locations_user_id ON user_locations(user_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_user_locations_city ON user_locations(city)")
            conn.commit()
            conn.close()
            
            if not self._spatialite_available:
                logger.warning("Spatialite non completamente disponibile - fallback a in-memory")
                self.db_mode = "memory"
                self.spatial_index = {}
                self.city_buffers = {}
            else:
                self.db_mode = "spatialite"
                self._seed_database_if_empty()
            
            logger.info(f"SpatialEngine initialized - Mode: {self.db_mode.upper()}")
            
        except sqlite3.OperationalError as e:
            error_str = str(e).lower()
            if any(keyword in error_str for keyword in ['mod_spatialite', 'no such function: init', 'no such function: geom', 'no spatialite']) or "no such function:" in error_str:
                logger.warning(f"Spatialite not available (fallback to in-memory): {e}")
                self.db_mode = "memory"
                self.spatial_index = {}
                self.city_buffers = {}
                self._spatialite_available = False
            else:
                logger.error(f"Database error: {e}")
                raise
        except Exception as e:
            logger.warning(f"Unexpected error initializing database: {e}")
            logger.warning("Falling back to in-memory mode")
            self.db_mode = "memory"
            self.spatial_index = {}
            self.city_buffers = {}
            self._spatialite_available = False
    
    def _seed_database_if_empty(self) -> int:
        if self.db_mode != "spatialite":
            return 0
        
        if not os.path.exists(self.LOCATIONS_FILE):
            logger.info(f"locations.json not found at {self.LOCATIONS_FILE}, skipping seeding")
            return 0
        
        try:
            with open(self.LOCATIONS_FILE, 'r', encoding='utf-8') as f:
                locations = json.load(f)
            
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM user_locations")
            if cursor.fetchone()[0] > 0:
                logger.info("Database already populated, skipping seed")
                conn.close()
                return 0
            
            insert_query = """
                INSERT OR REPLACE INTO user_locations 
                (user_id, timestamp, city, geom)
                VALUES (?, ?, ?, ?)
            """
            
            for loc in locations:
                wkt_point = f"POINT({float(loc['lng'])} {float(loc['lat'])})"
                cursor.execute(insert_query, (
                    loc['biotag'],
                    loc['timestamp'],
                    loc.get('city', ''),
                    wkt_point
                ))
            
            conn.commit()
            conn.close()
            
            return len(locations)
            
        except Exception as e:
            logger.error(f"Error seeding database: {e}")
            raise
    
    def register_user_locations(self, user_id: str, ping_locations: List[Dict]) -> None:
        if self._in_memory_mode:
            if user_id not in self.spatial_index:
                self.spatial_index[user_id] = deque(maxlen=1000)
            
            for ping in ping_locations:
                self.spatial_index[user_id].append({
                    'lat': float(ping['lat']),
                    'lng': float(ping['lng']),
                    'timestamp': ping['timestamp'],
                    'city': ping.get('city', '')
                })
        else:
            self._register_location_db(user_id, ping_locations)
    
    def _register_location_db(self, user_id: str, ping_locations: List[Dict]) -> None:
        if self.db_mode != "spatialite":
            return
        
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            for ping in ping_locations:
                geom = self._create_geom_from_text(ping['lng'], ping['lat'])
                cursor.execute("""
                    INSERT OR REPLACE INTO user_locations 
                    (user_id, timestamp, city, geom)
                    VALUES (?, ?, ?, ?)
                """, (user_id, ping['timestamp'], ping.get('city', ''), geom))
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            logger.error(f"Error registering location in DB: {e}")
            if user_id not in self.spatial_index:
                self.spatial_index[user_id] = deque(maxlen=1000)
            self.spatial_index[user_id].append({
                'lat': float(ping_locations[-1]['lat']),
                'lng': float(ping_locations[-1]['lng']),
                'timestamp': ping_locations[-1]['timestamp'],
                'city': ping_locations[-1].get('city', '')
            })
    
    def _create_geom_from_text(self, lng: float, lat: float) -> str:
        return f"POINT({lng} {lat})"
    
    def register_city_buffer(self, city: str, center_lat: float, center_lng: float, 
                            radius_km: Optional[float] = None) -> None:
        if city:
            self.city_buffers[city] = (center_lat, center_lng, 
                                       radius_km or self.default_buffer_radius_km)
    
    def check_location(self, recipient_iban: str, streaming_engine, 
                      user_biologics: List[Dict], city: str, biotag_id: Optional[str] = None) -> Tuple[str, float, str]:
        for loc in user_biologics:
            loc_city = loc.get('city', '')
            if city.lower() == loc_city.lower() or city in loc_city:
                return (
                    f"Location in area di interesse - {loc_city}",
                    0.0,
                    loc.get('description', '')
                )
        
        if city and city in self.city_buffers:
            return (
                f"Location in città conosciuta - {city}",
                0.0,
                self.city_buffers[city][2]
            )
        
        result = self.replace_static_city_lookup(city, biotag_id or '')
        
        if isinstance(result, tuple) and len(result) == 3:
            is_new_city = result[0] == "IS_NEW_CITY"
            distance = 100.0 if is_new_city else 0.0
            return (
                f"NEW CITY ALERT: {result[2]} - mai registrata" if is_new_city else f"Location: {result[2]}",
                distance,
                "Anomaly: New city detected" if is_new_city else "Location known"
            )
        
        return ("Location: UNKNOWN", 50.0, "No location data")
    
    def calculate_user_buffer(self, user_id: str, days: int = 30, 
                              percentile: float = 95) -> Optional[Tuple[float, float, float, float, float, float]]:
        if self._in_memory_mode:
            return self._calculate_buffer_memory(user_id, days, percentile)
        
        return self._calculate_buffer_spatialite(user_id, days, percentile)
    
    def _calculate_buffer_spatialite(self, user_id: str, days: int,
                                     percentile: float) -> Optional[Tuple[float, float, float, float, float, float]]:
        if self.db_mode != "spatialite":
            return self._calculate_buffer_memory(user_id, days, percentile)
        
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cutoff_date = (datetime.now() - timedelta(days=days)).isoformat()
            
            cursor.execute("""
                SELECT ST_Envelope(geom) as envelope_geom,
                       ST_MinX(ST_Envelope(geom)) as min_x,
                       ST_MaxX(ST_Envelope(geom)) as max_x,
                       ST_MinY(ST_Envelope(geom)) as min_y,
                       ST_MaxY(ST_Envelope(geom)) as max_y
                FROM user_locations 
                WHERE user_id = ? AND timestamp >= ?
                LIMIT 1
            """, (user_id, cutoff_date))
            
            row = cursor.fetchone()
            conn.close()
            
            if not row:
                return None
            
            min_lng = float(row['min_x'])
            max_lng = float(row['max_x'])
            min_lat = float(row['min_y'])
            max_lat = float(row['max_y'])
            center_lat = (min_lat + max_lat) / 2
            center_lng = (min_lng + max_lng) / 2
            
            return (min_lat, max_lat, min_lng, max_lng, center_lat, center_lng)
            
        except Exception as e:
            logger.error(f"Error calculating buffer with Spatialite: {e}")
            return self._calculate_buffer_memory(user_id, days, percentile)
    
    def _calculate_buffer_memory(self, user_id: str, days: int, 
                                 percentile: float) -> Optional[Tuple[float, float, float, float, float, float]]:
        ping_history = self.spatial_index.get(user_id, deque())
        
        if not ping_history:
            return None
        
        now = datetime.now()
        cutoff = now - timedelta(days=days)
        
        recent_pings = []
        for ping in ping_history:
            try:
                ping_time = datetime.fromisoformat(str(ping['timestamp']).replace('Z', '+00:00'))
                if ping_time >= cutoff:
                    recent_pings.append(ping)
            except (ValueError, KeyError):
                recent_pings.append(ping)
        
        if len(recent_pings) < 3:
            return None
        
        latitudes = [p['lat'] for p in recent_pings]
        longitudes = [p['lng'] for p in recent_pings]
        
        min_lat = min(latitudes)
        max_lat = max(latitudes)
        min_lng = min(longitudes)
        max_lng = max(longitudes)
        
        center_lat = (min_lat + max_lat) / 2
        center_lng = (min_lng + max_lng) / 2
        
        diagonal_km = self._haversine_diagonal(min_lat, min_lng, max_lat, max_lng)
        
        buffer_radius = diagonal_km * 1.5 if diagonal_km > 0 else self.default_buffer_radius_km
        
        return (min_lat, max_lat, min_lng, max_lng, center_lat, center_lng)
    
    def is_within_buffer(self, lat: float, lng: float, user_id: str, 
                         buffer_percentile: float = 95) -> Tuple[bool, float]:
        buffer = self.calculate_user_buffer(user_id, percentile=buffer_percentile)
        
        if not buffer:
            return True, 0.0
        
        min_lat, max_lat, min_lng, max_lng, center_lat, center_lng = buffer
        
        if lat < min_lat or lat > max_lat or lng < min_lng or lng > max_lng:
            distance = self._haversine_distance(lat, lng, center_lat, center_lng)
            return False, distance
        
        return True, 0.0
    
    def check_city_buffer(self, city: str, lat: float, lng: float) -> Tuple[bool, Optional[float]]:
        buffer = self.city_buffers.get(city)
        
        if not buffer:
            return True, 0.0
        
        center_lat, center_lng, radius = buffer
        distance = self._haversine_distance(lat, lng, center_lat, center_lng)
        
        return distance <= radius, max(0, distance - radius)
    
    def get_user_normal_locations(self, user_id: str, days: int = 30) -> List[Dict]:
        if self._in_memory_mode:
            return self._get_locations_memory(user_id, days)
        
        return self._get_locations_spatialite(user_id, days)
    
    def _get_locations_memory(self, user_id: str, days: int) -> List[Dict]:
        ping_history = self.spatial_index.get(user_id, deque())
        
        if not ping_history:
            return []
        
        now = datetime.now()
        cutoff = now - timedelta(days=days)
        
        normal_locations = []
        for ping in ping_history:
            try:
                ping_time = datetime.fromisoformat(str(ping['timestamp']).replace('Z', '+00:00'))
                if ping_time >= cutoff:
                    normal_locations.append({
                        'lat': ping['lat'],
                        'lng': ping['lng'],
                        'city': ping.get('city', ''),
                        'timestamp': ping['timestamp'],
                        'distance_from_center': 0
                    })
            except (ValueError, KeyError):
                pass
        
        return normal_locations
    
    def _get_locations_spatialite(self, user_id: str, days: int) -> List[Dict]:
        if self.db_mode != "spatialite":
            return self._get_locations_memory(user_id, days)
        
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cutoff_date = (datetime.now() - timedelta(days=days)).isoformat()
            
            cursor.execute("""
                SELECT user_id, timestamp, city, geom 
                FROM user_locations 
                WHERE user_id = ? AND timestamp >= ?
                ORDER BY timestamp DESC
            """, (user_id, cutoff_date))
            
            rows = cursor.fetchall()
            conn.close()
            
            locations = []
            for row in rows:
                locations.append({
                    'user_id': row[0],
                    'timestamp': row[1],
                    'city': row[2],
                    'geom': row[3],
                    'lat': float(row[3].y) if row[3] else None,
                    'lng': float(row[3].x) if row[3] else None,
                    'distance_from_center': 0
                })
            
            return locations
            
        except Exception as e:
            logger.error(f"Error fetching locations from Spatialite: {e}")
            return self._get_locations_memory(user_id, days)
    
    def _haversine_distance(self, lat1: float, lon1: float, lat2: float, lon2: float) -> float:
        R = self.EARTH_RADIUS_KM
        lat1_rad = math.radians(lat1)
        lat2_rad = math.radians(lat2)
        delta_lat = math.radians(lat2 - lat1)
        delta_lon = math.radians(lon2 - lon1)
        
        a = (math.sin(delta_lat / 2)**2 + 
             math.cos(lat1_rad) * math.cos(lat2_rad) * math.sin(delta_lon / 2)**2)
        c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
        
        return R * c
    
    def _haversine_diagonal(self, lat1: float, lon1: float, lat2: float, lon2: float) -> float:
        return max(
            self._haversine_distance(lat1, lon1, lat2, lon2),
            self._haversine_distance(lat1, lon1, lat1, lon2)
        )
    
    def replace_static_city_lookup(self, location_str: str, user_id: str) -> Tuple[float, float, str]:
        if not location_str:
            return (0.0, 0.0, 'UNKNOWN')
            
        city = location_str.split(" - ")[0].strip() if " - " in location_str else location_str.strip()
        city_lower = city.lower()
        
        if user_id and self._in_memory_mode:
            user_history = self.spatial_index.get(user_id, [])
            for ping in user_history:
                if ping.get('city', '').lower() == city_lower:
                    lat = ping['lat'] if ping['lat'] else 0.0
                    lng = ping['lng'] if ping['lng'] else 0.0
                    return (float(lat), float(lng), city)
        
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            cursor.execute("SELECT lat, lng, city FROM user_locations WHERE city_lower = ?", (city_lower,))
            row = cursor.fetchone()
            conn.close()
            
            if row and row['lat'] is not None:
                lat = float(row['lat'])
                lng = float(row['lng'])
                return (lat, lng, city)
            else:
                return (0.0, 0.0, city)
                
        except Exception as e:
            logger.warning(f"replace_static_city_lookup errore: {e}")
            return (0.0, 0.0, city)
    
    def get_geocoded_location(self, location_data, user_id: Optional[str] = None) -> Optional[Tuple[float, float, str]]:
        if isinstance(location_data, dict):
            if 'lat' in location_data and 'lng' in location_data:
                lat = float(location_data.get('lat', 0))
                lng = float(location_data.get('lng', 0))
                city = location_data.get('city', '')
                return (lat, lng, city)
        
        elif isinstance(location_data, str):
            result = self.replace_static_city_lookup(location_data, user_id or '')
            if isinstance(result, tuple) and len(result) == 3:
                return result
            return None
        
        return None


def parse_timestamp_naive(timestamp_str: str) -> datetime:
    if not timestamp_str:
        return datetime.now()
    
    ts_clean = timestamp_str.replace('Z', '+00:00')
    ts_clean = ts_clean.strip('"\'')
    
    try:
        if 'T' in ts_clean:
            return datetime.fromisoformat(ts_clean)
        
        if len(ts_clean) >= 10:
            return datetime.strptime(ts_clean[:10], '%Y-%m-%d')
        
        return datetime.now()
    except ValueError:
        return datetime.now()

def extract_city_from_location(location_str: str) -> str:
    if not location_str:
        return ''
    
    parts = location_str.split(' - ')
    if len(parts) > 1:
        city = parts[0].strip()
        city = unicodedata.normalize('NFKD', city).encode('ASCII', 'ignore').decode('utf-8')
        return city
    
    return location_str.strip()

def haversine_distance(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    engine = SpatialEngine()
    return engine._haversine_distance(lat1, lon1, lat2, lon2)
