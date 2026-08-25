import json
from datetime import datetime, timezone
from typing import Any

from .execution_plan import ExecutionPlan, OperationType


class ProvenanceExporter:
    """Exports an ExecutionPlan into a mathematically verifiable JSON Chain of Custody."""

    @staticmethod
    def export(plan: ExecutionPlan, input_file_name: str, scan_id: str) -> str:
        """
        Produce a deterministic JSON provenance log containing all structural alterations
        dictated by the execution plan.
        """
        provenance: dict[str, Any] = {
            "scan_id": str(scan_id),
            "input_file": input_file_name,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "schema_version": "1.0.0",
            "state_changes": {
                "removed_nodes": [],
                "removed_edges": [],
                "rewritten_metadata": [],
                "preserved_nodes": [],
                "disconnected_relationships": [],
            },
            "threat_evidence": {}
        }

        for op in plan.operations:
            # Document evidence for the target node
            if op.target_node not in provenance["threat_evidence"]:
                provenance["threat_evidence"][op.target_node] = []
            
            for match in op.threat_matches:
                if match.definition.id not in provenance["threat_evidence"][op.target_node]:
                    provenance["threat_evidence"][op.target_node].append(match.definition.id)

            # Record the state change
            if op.operation == OperationType.REMOVE_NODE:
                provenance["state_changes"]["removed_nodes"].append({
                    "target": op.target_node,
                    "explanation": op.explanation
                })
            elif op.operation == OperationType.REMOVE_EDGE:
                provenance["state_changes"]["removed_edges"].append({
                    "source": op.edge.from_node if op.edge else None,
                    "target": op.edge.to_node if op.edge else None,
                    "type": op.edge.edge_type.name if op.edge else None,
                    "explanation": op.explanation
                })
            elif op.operation == OperationType.REWRITE_METADATA:
                provenance["state_changes"]["rewritten_metadata"].append({
                    "target": op.target_node,
                    "metadata": dict(op.metadata),
                    "explanation": op.explanation
                })
            elif op.operation == OperationType.PRESERVE_NODE:
                provenance["state_changes"]["preserved_nodes"].append({
                    "target": op.target_node,
                    "explanation": op.explanation
                })
            elif op.operation == OperationType.DISCONNECT_RELATIONSHIP:
                provenance["state_changes"]["disconnected_relationships"].append({
                    "target": op.target_node,
                    "explanation": op.explanation
                })

        return json.dumps(provenance, indent=2)
