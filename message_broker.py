#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Message Broker - Sistema Pub/Sub locale basato su threading e queue.Queue
Simula un broker Kafka-like per elaborazione streaming real-time
"""

import threading
import queue
import time
from typing import Dict, Callable, Any, List


class EventBroker:
    """
    Broker di eventi Pub/Sub locale.
    
    Gestisce topic come dizionari di code (queue.Queue), con multiple subscriber
    per ogni topic che elaborano messaggi in parallelo.
    """
    
    def __init__(self, num_subscribers_per_topic: int = 2):
        """
        Inizializza il broker.
        
        Args:
            num_subscribers_per_topic: Numero di subscriber (thread) per ogni topic.
                                      Default 2 per load balancing.
        """
        self.topics: Dict[str, queue.Queue] = {}
        self.num_subscribers_per_topic = num_subscribers_per_topic
        self._threads: List[threading.Thread] = []
    
    def _ensure_topic(self, topic_name: str) -> queue.Queue:
        """
        Assicura che il topic esiste, creando una coda se necessario.
        
        Args:
            topic_name: Nome del topic da creare o recuperare
            
        Returns:
            queue.Queue del topic
        """
        if topic_name not in self.topics:
            self.topics[topic_name] = queue.Queue()
        return self.topics[topic_name]
    
    def publish(self, topic_name: str, message: Any) -> bool:
        """
        Pubblica un messaggio su un topic.
        
        Args:
            topic_name: Nome del topic
            message: Messaggio da pubblicare (dizionario transazione, alert, ecc.)
            
        Returns:
            True se pubblicata con successo, False altrimenti
        """
        try:
            topic_queue = self._ensure_topic(topic_name)
            topic_queue.put(message)
            return True
        except Exception as e:
            print(f"[BROKER] Errore nella pubblicazione su {topic_name}: {e}")
            return False
    
    def subscribe(self, topic_name: str, callback_function: Callable[[Any], None]) -> None:
        """
        Sottoscrivi a un topic. Avvia un thread daemon che ascolta la coda.
        
        Args:
            topic_name: Nome del topic da sottoscrivere
            callback_function: Funzione callback chiamata per ogni messaggio ricevuto.
                               Riceve il messaggio come argomento.
                                
        Nota:
        Avvia multiple istanze (num_subscribers_per_topic) dello stesso callback
        per load balancing tra subscriber.
        """
        topic_queue = self._ensure_topic(topic_name)
        
        # Avvia thread daemon per ogni subscriber richiesto
        for i in range(self.num_subscribers_per_topic):
            thread = threading.Thread(
                target=self._listener_thread,
                args=(topic_queue, callback_function, i),
                daemon=True,
                name=f"BrokerSubscriber-{topic_name}-{i}"
            )
            thread.start()
            self._threads.append(thread)
    
    def _listener_thread(self, topic_queue: queue.Queue, callback: Callable[[Any], None], thread_id: int) -> None:
        """
        Thread listener che ascolta il topic e chiama il callback.
        
        Args:
            topic_queue: Coda del topic
            callback: Funzione callback da invocare
            thread_id: ID del thread (per identificazione)
        """
        while True:  # Thread daemon che gira per sempre
            try:
                message = topic_queue.get(timeout=0.1)  # Timeout per non bloccare
                callback(message)
                topic_queue.task_done()
            except queue.Empty:
                continue
            except Exception as e:
                print(f"[BROKER ERROR] Subscriber {thread_id} su {topic_queue}: {e}")
                continue
    
    def get_queue_size(self, topic_name: str) -> int:
        """
        Restituisce la dimensione della coda di un topic.
        
        Args:
            topic_name: Nome del topic
            
        Returns:
            Numero di messaggi in coda, o 0 se topic non esiste
        """
        if topic_name in self.topics:
            return self.topics[topic_name].qsize()
        return 0
    
    def get_all_topics(self) -> Dict[str, queue.Queue]:
        """
        Restituisce tutte le code dei topic.
        
        Returns:
            Dizionario di code dei topic
        """
        return self.topics
    
    def close(self) -> None:
        """
        Chiude il broker (opzionale, i thread sono daemon e terminano con l'interpreter).
        """
        self.topics.clear()
        self._threads.clear()


if __name__ == '__main__':
    # Test semplice
    broker = EventBroker(num_subscribers_per_topic=1)
    
    def on_message(msg):
        print(f" Ricevuto: {msg}")
    
    broker.subscribe('test_topic', on_message)
    
    print("Pubblico messaggi...")
    for i in range(5):
        broker.publish('test_topic', f'Messaggio {i}')
        time.sleep(0.5)
    
    print("Fine test")
