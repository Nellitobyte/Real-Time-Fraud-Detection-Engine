"""Event Broker partizionato per chiave (FIFO garantito per singolo utente/IBAN)."""

from __future__ import annotations

import logging
import queue
import threading
import zlib
from collections.abc import Callable
from typing import Any

logger = logging.getLogger(__name__)


class PartitionedEventBroker:
    """Broker Pub/Sub locale stile Kafka con partizionamento deterministico per chiave."""

    def __init__(self, num_partitions: int = 4) -> None:
        self.num_partitions = max(1, num_partitions)
        self._topic_queues: dict[str, list[queue.Queue[Any]]] = {}
        self._topic_callbacks: dict[str, list[Callable[[Any], None]]] = {}
        self._threads: list[threading.Thread] = []
        self._stop_event = threading.Event()
        self._lock = threading.Lock()

    def _ensure_topic(self, topic_name: str, partitions: int | None = None) -> list[queue.Queue[Any]]:
        with self._lock:
            if topic_name not in self._topic_queues:
                count = partitions or self.num_partitions
                self._topic_queues[topic_name] = [queue.Queue() for _ in range(count)]
                self._topic_callbacks[topic_name] = []
            return self._topic_queues[topic_name]

    def subscribe(self, topic_name: str, callback: Callable[[Any], None], partitions: int | None = None) -> None:
        """Registra un subscriber avviando un worker dedicato per ciascuna partizione."""
        queues = self._ensure_topic(topic_name, partitions=partitions)
        with self._lock:
            self._topic_callbacks[topic_name].append(callback)
            for idx, part_q in enumerate(queues):
                thread = threading.Thread(
                    target=self._worker_loop,
                    args=(topic_name, idx, part_q, callback),
                    daemon=True,
                    name=f"Broker-{topic_name}-P{idx}",
                )
                thread.start()
                self._threads.append(thread)

    def _worker_loop(
        self,
        topic_name: str,
        partition_id: int,
        part_queue: queue.Queue[Any],
        callback: Callable[[Any], None],
    ) -> None:
        while not self._stop_event.is_set() or not part_queue.empty():
            try:
                msg = part_queue.get(timeout=0.05)
            except queue.Empty:
                continue
            try:
                callback(msg)
            except Exception as exc:
                logger.exception(
                    "Errore subscriber %s[P%d]: %s", topic_name, partition_id, exc
                )
            finally:
                part_queue.task_done()

    def publish(self, topic_name: str, message: Any, key: str | None = None) -> int:
        """Pubblica il messaggio sulla partizione deterministica della chiave."""
        queues = self._ensure_topic(topic_name)
        if key:
            part_idx = zlib.crc32(key.encode("utf-8")) % len(queues)
        else:
            part_idx = 0
        queues[part_idx].put(message)
        return part_idx

    def wait_until_drained(self, timeout: float = 30.0) -> bool:
        """Attende il completamento di tutti i messaggi accodati su tutti i topic."""
        # queue.join() non ha timeout nativo: facciamo polling breve senza busy loop
        import time

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                queues = [q for q_list in self._topic_queues.values() for q in q_list]
            if all(q.unfinished_tasks == 0 for q in queues):
                return True
            time.sleep(0.02)
        return False

    def close(self) -> None:
        """Drena le code residue e arresta pulitamente i worker."""
        self.wait_until_drained(timeout=5.0)
        self._stop_event.set()
        for t in self._threads:
            t.join(timeout=1.0)
        self._threads.clear()
