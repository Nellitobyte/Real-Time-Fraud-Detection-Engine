"""Pilastro 1: Graph AML Incrementale con NetworkX (Zero Data Leakage)."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import networkx as nx


@dataclass(slots=True)
class GraphAnalysisResult:
    graph_score: float
    pattern: str
    cycle_nodes: list[str] = field(default_factory=list)
    fan_out_count: int = 0
    fan_in_count: int = 0
    sender_pagerank: float = 0.0
    shared_mule_senders: int = 0
    reason: str = ""


class TemporalTransactionGraph:
    """Grafo incrementale orientato per rilevare cicli AML, Fan-Out, Fan-In e Mule condivisi."""

    def __init__(
        self,
        aml_window_hours: float = 72.0,
        aml_min_edge_amount: float = 100.0,
        fan_window_hours: float = 2.0,
        fan_out_threshold: int = 8,
        fan_in_threshold: int = 8,
    ) -> None:
        self.aml_window = timedelta(hours=aml_window_hours)
        self.aml_min_edge_amount = aml_min_edge_amount
        self.fan_window = timedelta(hours=fan_window_hours)
        self.fan_out_threshold = fan_out_threshold
        self.fan_in_threshold = fan_in_threshold

        self.graph = nx.MultiDiGraph()
        self._recent_digraph = nx.DiGraph()
        self._outgoing_events: dict[str, deque[tuple[datetime, str, float]]] = defaultdict(deque)
        self._incoming_events: dict[str, deque[tuple[datetime, str, float]]] = defaultdict(deque)
        self._unverified_recipient_senders: dict[str, set[str]] = defaultdict(set)
        self.flagged_aml_nodes: set[str] = set()
        self.detected_cycles: list[list[str]] = []
        self._pagerank_cache: dict[str, float] = {}
        self._edge_counter = 0

    def _prune_window(
        self,
        queue_map: dict[str, deque[tuple[datetime, str, float]]],
        node: str,
        cutoff: datetime,
    ) -> deque[tuple[datetime, str, float]]:
        q = queue_map[node]
        while q and q[0][0] < cutoff:
            q.popleft()
        return q

    def _find_closing_aml_cycle(
        self,
        sender: str,
        recipient: str,
        timestamp: datetime,
    ) -> list[str]:
        """Verifica se l'arco sender->recipient chiude un ciclo temporale esistente recipient~>sender."""
        if sender == recipient:
            return []
        if recipient not in self._recent_digraph or sender not in self._recent_digraph:
            return []

        cutoff = timestamp - self.aml_window
        queue: deque[list[str]] = deque([[recipient]])
        visited: set[str] = {recipient}

        while queue:
            path = queue.popleft()
            if len(path) >= 5:
                continue
            current = path[-1]
            for neighbor in self._recent_digraph.successors(current):
                edge_data = self._recent_digraph[current][neighbor]
                if edge_data.get("last_ts", datetime.min) < cutoff:
                    continue
                if edge_data.get("max_amount", 0.0) < self.aml_min_edge_amount:
                    continue
                if neighbor == sender and len(path) >= 2:
                    return [sender, *path, sender]
                if neighbor not in visited and neighbor != sender:
                    visited.add(neighbor)
                    queue.append([*path, neighbor])
        return []

    def ingest_and_analyze(
        self,
        sender: str,
        recipient: str,
        amount: float,
        timestamp: datetime,
        tx_id: str,
        transaction_type: str = "transfer",
        is_unverified_external: bool = False,
    ) -> GraphAnalysisResult:
        """Analizza la transazione in tempo reale e aggiorna il grafo (zero look-ahead)."""
        if not sender or not recipient or amount <= 0.0:
            return GraphAnalysisResult(graph_score=0.0, pattern="NONE")

        cycle_nodes: list[str] = []
        if amount >= self.aml_min_edge_amount:
            cycle_nodes = self._find_closing_aml_cycle(sender, recipient, timestamp)

        is_transfer = transaction_type.lower() == "transfer"
        shared_mule_senders = 0
        if is_transfer and is_unverified_external:
            self._unverified_recipient_senders[recipient].add(sender)
            shared_mule_senders = len(self._unverified_recipient_senders[recipient])

        is_shared_mule = shared_mule_senders >= 2

        self.graph.add_edge(
            sender,
            recipient,
            amount=amount,
            timestamp=timestamp,
            tx_id=tx_id,
            is_aml=bool(cycle_nodes) or is_shared_mule,
        )
        if self._recent_digraph.has_edge(sender, recipient):
            edge_attr = self._recent_digraph[sender][recipient]
            edge_attr["last_ts"] = max(edge_attr["last_ts"], timestamp)
            edge_attr["max_amount"] = max(edge_attr["max_amount"], amount)
        else:
            self._recent_digraph.add_edge(
                sender,
                recipient,
                last_ts=timestamp,
                max_amount=amount,
            )

        self._edge_counter += 1
        if self._edge_counter % 25 == 0:
            self._pagerank_cache = {}

        fan_cutoff = timestamp - self.fan_window
        unique_out = 0
        unique_in = 0
        if is_transfer:
            out_q = self._prune_window(self._outgoing_events, sender, fan_cutoff)
            out_q.append((timestamp, recipient, amount))
            unique_out = len({dst for ts, dst, _ in out_q if ts >= fan_cutoff})

            in_q = self._prune_window(self._incoming_events, recipient, fan_cutoff)
            in_q.append((timestamp, sender, amount))
            unique_in = len({src for ts, src, _ in in_q if ts >= fan_cutoff})

        graph_score = 0.0
        pattern = "NONE"
        reasons: list[str] = []

        if cycle_nodes:
            self.flagged_aml_nodes.update(cycle_nodes)
            self.detected_cycles.append(cycle_nodes)
            graph_score = 1.0
            pattern = "AML_CYCLE"
            reasons.append(f"Money Laundering Cycle: {' -> '.join(cycle_nodes)}")

        if unique_out >= self.fan_out_threshold:
            if graph_score < 0.85:
                graph_score = 0.85
                pattern = "FAN_OUT"
            reasons.append(f"Fan-Out Smurfing: {unique_out} destinatari unici in finestra rapida")

        if unique_in >= self.fan_in_threshold:
            if graph_score < 0.82:
                graph_score = 0.82
                pattern = "FAN_IN"
            reasons.append(
                f"Fan-In Mule Collector: {unique_in} mittenti verso {recipient} in finestra rapida"
            )

        if is_shared_mule:
            self.flagged_aml_nodes.add(recipient)
            if graph_score < 0.86:
                graph_score = 0.86
                pattern = "SHARED_MULE"
            reasons.append(
                f"Shared Mule IBAN: beneficiario esterno non verificato riceve da "
                f"{shared_mule_senders} utenti distinti"
            )

        if (
            not cycle_nodes
            and not is_shared_mule
            and amount >= 500.0
            and (sender in self.flagged_aml_nodes or recipient in self.flagged_aml_nodes)
        ):
            if graph_score < 0.75:
                graph_score = 0.75
                pattern = "AML_RING_MEMBER"
            reasons.append("Controparte coinvolta in precedente ciclo AML")

        pr = self._get_pagerank(sender)
        return GraphAnalysisResult(
            graph_score=round(graph_score, 3),
            pattern=pattern,
            cycle_nodes=cycle_nodes,
            fan_out_count=unique_out,
            fan_in_count=unique_in,
            sender_pagerank=round(pr, 4),
            shared_mule_senders=shared_mule_senders,
            reason="; ".join(reasons),
        )

    def _get_pagerank(self, node: str) -> float:
        if not self._pagerank_cache and self.graph.number_of_nodes() > 0:
            try:
                self._pagerank_cache = nx.pagerank(self._recent_digraph, alpha=0.85)
            except Exception:
                self._pagerank_cache = {}
        return self._pagerank_cache.get(node, 0.0)

    def export_network_snapshot(self) -> dict[str, Any]:
        """Esporta nodi, archi e PageRank per la visualizzazione in dashboard."""
        if self.graph.number_of_nodes() == 0:
            return {"nodes": [], "edges": [], "cycles": []}

        try:
            pr = nx.pagerank(self._recent_digraph, alpha=0.85)
        except Exception:
            pr = {n: 0.0 for n in self.graph.nodes()}

        nodes = [
            {
                "id": node,
                "degree": self.graph.degree(node),
                "pagerank": round(pr.get(node, 0.0), 4),
                "is_aml": node in self.flagged_aml_nodes,
            }
            for node in self.graph.nodes()
        ]
        edges = [
            {
                "source": u,
                "target": v,
                "amount": float(data.get("amount", 0.0)),
                "tx_id": str(data.get("tx_id", "")),
                "is_aml": bool(data.get("is_aml", False))
                or (u in self.flagged_aml_nodes and v in self.flagged_aml_nodes),
            }
            for u, v, data in self.graph.edges(data=True)
        ]
        return {
            "nodes": nodes,
            "edges": edges,
            "cycles": self.detected_cycles,
        }
