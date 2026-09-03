import argparse
import csv
import logging
import os
import time
import tracemalloc
import uuid
from pathlib import Path
from zipfile import BadZipFile

from core_engine.ooxml.cdr_engine import OOXMLCDREngine
from core_engine.ooxml.graph_builder import Builder

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")


def get_graph_metrics(file_path: Path):
    try:
        builder = Builder()
        graph = builder.build(str(file_path))
        return len(graph.nodes), len(graph.edges)
    except Exception as e:
        return 0, 0


def run_benchmark(input_dir: Path, output_csv: Path):
    if not input_dir.exists() or not input_dir.is_dir():
        logging.error(f"Directory {input_dir} does not exist.")
        return

    files = [f for f in input_dir.iterdir() if f.is_file() and not f.name.startswith(".")]
    if not files:
        logging.warning(f"No files found in {input_dir}.")
        return

    results = []
    
    # We will test 3 modes for the ablation study:
    # 1. Standard (Full Defense)
    # 2. No Allowlist (Relies only on known threat matchers)
    # 3. No GC (Leaves orphaned payloads behind)
    modes = [
        {"name": "Standard", "disable_allowlist": False, "disable_gc": False},
        {"name": "Ablation_NoAllowlist", "disable_allowlist": True, "disable_gc": False},
        {"name": "Ablation_NoGC", "disable_allowlist": False, "disable_gc": True},
    ]

    temp_dir = Path("scratch/benchmark_temp")
    temp_dir.mkdir(parents=True, exist_ok=True)

    for mode in modes:
        logging.info(f"--- Starting Mode: {mode['name']} ---")
        engine = OOXMLCDREngine(
            disable_allowlist=mode["disable_allowlist"],
            disable_gc=mode["disable_gc"]
        )

        for filepath in files:
            logging.info(f"Processing: {filepath.name} ({mode['name']})")
            
            # Initial Metrics
            init_nodes, init_edges = get_graph_metrics(filepath)
            init_size = filepath.stat().st_size
            
            out_file = temp_dir / f"{uuid.uuid4().hex}.docx"
            
            # Measure Peak RAM and Time
            tracemalloc.start()
            t0 = time.perf_counter()
            
            error_msg = ""
            try:
                engine.sanitize(str(filepath), str(out_file))
            except Exception as e:
                error_msg = str(e)
            
            duration_ms = (time.perf_counter() - t0) * 1000
            current, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            
            peak_mb = peak / (1024 * 1024)
            
            # Final Metrics
            final_nodes, final_edges = 0, 0
            final_size = 0
            if out_file.exists():
                final_nodes, final_edges = get_graph_metrics(out_file)
                final_size = out_file.stat().st_size
                out_file.unlink() # Cleanup

            results.append({
                "filename": filepath.name,
                "mode": mode["name"],
                "initial_size_bytes": init_size,
                "final_size_bytes": final_size,
                "initial_nodes": init_nodes,
                "initial_edges": init_edges,
                "final_nodes": final_nodes,
                "final_edges": final_edges,
                "processing_time_ms": round(duration_ms, 2),
                "peak_ram_mb": round(peak_mb, 2),
                "error": error_msg
            })

    # Write to CSV
    keys = results[0].keys()
    with open(output_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=keys)
        writer.writeheader()
        writer.writerows(results)
    
    logging.info(f"Benchmarking complete. Results saved to {output_csv}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CDR Benchmarking Suite")
    parser.add_argument("--corpus", type=str, default="malware corpus", help="Directory containing test files")
    parser.add_argument("--output", type=str, default="benchmark_results.csv", help="Output CSV file path")
    args = parser.parse_args()
    
    run_benchmark(Path(args.corpus), Path(args.output))
