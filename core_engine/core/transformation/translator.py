import hashlib
import re
import zipfile
from typing import List

from .execution_plan import ExecutionPlan, OperationType


class ThreatIntelligenceTranslator:
    """Translates forensic execution plans into actionable SecOps YARA rules."""

    @staticmethod
    def generate_yara(plan: ExecutionPlan, input_zip_path: str) -> str:
        """
        Reads the removed node payloads directly from the raw document, computes
        structural hashes, and extracts hybrid signatures (ASCII strings & mid-payload hex).
        Returns a single string containing all generated YARA rules.
        """
        rules: List[str] = []
        ascii_regex = re.compile(rb'[\x20-\x7E]{8,}')

        try:
            with zipfile.ZipFile(input_zip_path, 'r') as zf:
                # Collect physical parts removed directly or orphaned via severed relationships
                nodes_to_extract = []
                for op in plan.operations:
                    if op.operation == OperationType.REMOVE_NODE:
                        t = op.target_node
                        if t.startswith("PART::"):
                            t = t[6:]
                        nodes_to_extract.append((t, [m.definition.id for m in op.threat_matches]))
                    elif op.operation == OperationType.REMOVE_EDGE and op.edge:
                        if op.edge.edge_type.name == "RELATIONSHIP":
                            t = op.edge.to_node
                            if t.startswith("PART::"):
                                t = t[6:]
                            nodes_to_extract.append((t, [m.definition.id for m in op.threat_matches]))
                
                # De-duplicate
                seen = set()
                unique_nodes = []
                for n, threats in nodes_to_extract:
                    if n not in seen:
                        seen.add(n)
                        unique_nodes.append((n, threats))

                for node_id, threat_ids in unique_nodes:
                    try:
                        raw_bytes = zf.read(node_id)
                        if not raw_bytes:
                            continue

                        filesize = len(raw_bytes)
                        sha256_hash = hashlib.sha256(raw_bytes).hexdigest()
                            
                        # 1. Mid-Payload Hex (Skip the first 10% or up to 64 bytes to avoid common headers)
                        # Fallback to start if file is very small.
                        hex_condition = ""
                        hex_string = ""
                        if filesize > 32:
                            offset = min(64, filesize // 4)
                            chunk_size = min(32, filesize - offset)
                            hex_chunk = raw_bytes[offset:offset+chunk_size]
                            hex_string = " ".join(f"{b:02x}" for b in hex_chunk)
                            hex_condition = "$mid_payload_hex"
                        else:
                            hex_chunk = raw_bytes
                            hex_string = " ".join(f"{b:02x}" for b in hex_chunk)
                            hex_condition = "$payload_hex"

                        # 2. String Extraction (ASCII)
                        found_strings = ascii_regex.findall(raw_bytes)
                        # Take top 3 longest unique strings as signatures
                        unique_strings = sorted(list(set(found_strings)), key=len, reverse=True)[:3]
                        
                        # Build the rule
                        rule_lines = [
                            f"rule CDR_Extracted_{sha256_hash[:8]} {{",
                            "    meta:",
                            "        description = \"Auto-generated YARA rule from CDR platform\"",
                            "        author = \"CDR Intelligence Translator\"",
                            f"        hash = \"{sha256_hash}\"",
                            f"        structural_location = \"{node_id}\"",
                            f"        threats = \"{','.join(threat_ids)}\"",
                            "    strings:"
                        ]
                        
                        rule_lines.append(f"        {hex_condition} = {{ {hex_string} }}")
                        
                        string_conds = []
                        for idx, b_str in enumerate(unique_strings):
                            try:
                                # Safe decoding for the yara string definition
                                s = b_str.decode('ascii').replace('"', '\\"').replace('\\', '\\\\')
                                rule_lines.append(f"        $ascii_str_{idx} = \"{s}\" ascii wide nocase")
                                string_conds.append(f"$ascii_str_{idx}")
                            except Exception:
                                pass
                                
                        rule_lines.append("    condition:")
                        # Combine condition: Require Hash OR (Hex AND Any String)
                        # If no strings, just require Hex OR Hash
                        condition = f"hash.sha256(0, filesize) == \"{sha256_hash}\""
                        if string_conds:
                            condition += f" or ({hex_condition} and any of ($ascii_str_*))"
                        else:
                            condition += f" or {hex_condition}"
                            
                        rule_lines.append(f"        {condition}")
                        rule_lines.append("}")
                        
                        rules.append("\n".join(rule_lines))
                        
                    except KeyError:
                        # The node didn't actually exist in the zip file (e.g. simulated or in-memory virtual node)
                        continue
        except Exception as e:
            # Safely catch corrupted zips or file locks
            import logging
            logging.error(f"ThreatIntelligenceTranslator failed to read zip {input_zip_path}: {e}")

        return "\n\n".join(rules)
