"""
Attack Path Reconstruction (NetworkX)
Subsystem 5: AI/ML Anomaly Detection, Scoring & Recommendation Engine (SIH1744 / NIA)

Builds a directed multi-layer graph linking:
  User Account -> Parent Process -> Child Process -> Registry Key / File / Remote IP
and computes node betweenness centrality to isolate the root-cause patient-zero
execution chain.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import networkx as nx


@dataclass(frozen=True)
class GraphNode:
    node_id: str
    node_type: str                  # "User" | "Process" | "RegistryKey" | "File" | "RemoteIP"
    label: str
    betweenness_centrality: float = 0.0


@dataclass(frozen=True)
class AttackChainSummary:
    """Root-cause patient-zero execution chain isolated by betweenness centrality."""
    patient_zero_node: str
    max_betweenness: float
    chain_nodes: List[str] = field(default_factory=list)
    total_nodes: int = 0
    total_edges: int = 0


class AttackGraphBuilder:
    """Builds a directed multi-layer attack graph and isolates patient-zero chains."""

    def __init__(self) -> None:
        self.graph: nx.DiGraph = nx.DiGraph()

    def _add_node(self, node_id: str, node_type: str, label: str) -> None:
        if not self.graph.has_node(node_id):
            self.graph.add_node(node_id, node_type=node_type, label=label)

    def add_execution_chain(
        self,
        user_account: str,
        parent_process: str,
        child_process: str,
        registry_key: Optional[str] = None,
        file_path: Optional[str] = None,
        remote_ip: Optional[str] = None,
    ) -> None:
        """Links User -> Parent Process -> Child Process -> Registry/File/Remote IP."""
        u_id = f"user:{user_account}"
        p_id = f"proc:{parent_process}"
        c_id = f"proc:{child_process}"

        self._add_node(u_id, "User", user_account)
        self._add_node(p_id, "Process", parent_process)
        self._add_node(c_id, "Process", child_process)

        self.graph.add_edge(u_id, p_id, relation="LOGON_EXEC")
        self.graph.add_edge(p_id, c_id, relation="SPAWNED")

        if registry_key:
            r_id = f"reg:{registry_key}"
            self._add_node(r_id, "RegistryKey", registry_key)
            self.graph.add_edge(c_id, r_id, relation="MODIFIED_REGISTRY")

        if file_path:
            f_id = f"file:{file_path}"
            self._add_node(f_id, "File", file_path)
            self.graph.add_edge(c_id, f_id, relation="DROPPED_FILE")

        if remote_ip:
            ip_id = f"ip:{remote_ip}"
            self._add_node(ip_id, "RemoteIP", remote_ip)
            self.graph.add_edge(c_id, ip_id, relation="CONNECTED_TO")

    def compute_betweenness_centrality(self) -> Dict[str, float]:
        """Computes betweenness centrality for all nodes in the directed attack graph."""
        if self.graph.number_of_nodes() == 0:
            return {}
        return nx.betweenness_centrality(self.graph, normalized=True)

    def isolate_patient_zero(self) -> AttackChainSummary:
        """Identifies the highest-centrality pivot node and reconstructs its root-cause chain."""
        centrality = self.compute_betweenness_centrality()
        if not centrality:
            return AttackChainSummary(patient_zero_node="", max_betweenness=0.0)

        pivot_node = max(centrality, key=lambda n: centrality[n])
        max_bc = round(centrality[pivot_node], 4)

        # Reconstruct ancestors -> pivot -> descendants
        ancestors = sorted(nx.ancestors(self.graph, pivot_node))
        descendants = sorted(nx.descendants(self.graph, pivot_node))
        chain = ancestors + [pivot_node] + descendants

        return AttackChainSummary(
            patient_zero_node=pivot_node,
            max_betweenness=max_bc,
            chain_nodes=chain,
            total_nodes=self.graph.number_of_nodes(),
            total_edges=self.graph.number_of_edges(),
        )
