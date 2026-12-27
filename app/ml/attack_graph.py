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
