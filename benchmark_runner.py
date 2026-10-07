import argparse
import csv
import logging
import time
import tracemalloc
import uuid
import shutil
from pathlib import Path

from core_engine.ooxml.cdr_engine import OOXMLCDREngine
from core_engine.ooxml.graph_builder import Builder
from sanitizer import detect_file_type

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")


def get_graph_metrics(file_path: Path):
    try:
        builder = Builder()
        graph = builder.build(str(file_path))
        return len(graph.nodes), len(graph.edges)
    except Exception:
        return 0, 0


def process_file(engine, filepath: Path, mode_name: str, corpus_type: str, temp_dir: Path, pass_num: int = 1):
    logging.info(f"Processing: {filepath.name} ({mode_name} - Pass {pass_num})")
    
    # 6. Container Disguise Bypass Mitigation (Magic Bytes)
    magic_byte_cat = "UNKNOWN"
    try:
        detected = detect_file_type(str(filepath))
        magic_byte_cat = detected.get("category", "UNKNOWN")
    except Exception:
        pass

    init_nodes, init_edges = get_graph_metrics(filepath)
    init_size = filepath.stat().st_size
    
    out_file = temp_dir / f"{uuid.uuid4().hex}.docx"
    
    # Measure Peak RAM and Time
    tracemalloc.start()
    t0 = time.perf_counter()
    
    error_msg = ""
    threats_found = 0
    try:
        report = engine.sanitize_with_report(str(filepath), str(out_file))
        threats_found = len(report.threat_matches)
    except Exception as e:
        error_msg = str(e)
    
    duration_ms = (time.perf_counter() - t0) * 1000
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    
    peak_mb = peak / (1024 * 1024)
    
    final_nodes, final_edges = 0, 0
    final_size = 0
    if out_file.exists():
        final_nodes, final_edges = get_graph_metrics(out_file)
        final_size = out_file.stat().st_size

    result = {
        "filename": filepath.name,
        "corpus_type": corpus_type,
        "mode": f"{mode_name}_Pass_{pass_num}" if pass_num > 1 else mode_name,
        "initial_size_bytes": init_size,
        "final_size_bytes": final_size,
        "initial_nodes": init_nodes,
        "initial_edges": init_edges,
        "final_nodes": final_nodes,
        "final_edges": final_edges,
        "processing_time_ms": round(duration_ms, 2),
        "peak_ram_mb": round(peak_mb, 2),
        "magic_byte_category": magic_byte_cat,
        "threats_found": threats_found,
        "error": error_msg
    }
    
    return result, out_file


def run_benchmark(malware_dir: Path, benign_dir: Path, output_csv: Path):
    results = []
    temp_dir = Path("scratch/benchmark_temp")
    temp_dir.mkdir(parents=True, exist_ok=True)

    corpora = []
    if malware_dir.exists() and malware_dir.is_dir():
        m_files = [f for f in malware_dir.iterdir() if f.is_file() and not f.name.startswith(".")]
        corpora.append(("Malware", m_files))
    
    if benign_dir.exists() and benign_dir.is_dir():
        b_files = [f for f in benign_dir.iterdir() if f.is_file() and not f.name.startswith(".")]
        corpora.append(("Benign", b_files))

    if not corpora:
        logging.error("No valid files found in either corpus directory.")
        return

    # Modes for Ablation and Standard testing
    modes = [
        {"name": "Standard", "disable_allowlist": False, "disable_gc": False},
        {"name": "Ablation_NoAllowlist", "disable_allowlist": True, "disable_gc": False},
        {"name": "Ablation_NoGC", "disable_allowlist": False, "disable_gc": True},
    ]

    for mode in modes:
        logging.info(f"\n=== Starting Mode: {mode['name']} ===")
        engine = OOXMLCDREngine(
            disable_allowlist=mode["disable_allowlist"],
            disable_gc=mode["disable_gc"]
        )

        for corpus_type, files in corpora:
            for filepath in files:
                # 1. Main Pass
                res, out_file = process_file(engine, filepath, mode['name'], corpus_type, temp_dir)
                results.append(res)
                
                # 8. Re-Upload / Idempotency Stability (Only run on Standard mode)
                if mode['name'] == "Standard" and out_file.exists() and not res["error"]:
                    current_file = out_file
                    for pass_num in range(2, 6): # Passes 2 to 5
                        res_pass, next_out = process_file(engine, current_file, mode['name'], corpus_type, temp_dir, pass_num)
                        results.append(res_pass)
                        if current_file.exists():
                            current_file.unlink() # Cleanup previous
                        if not next_out.exists():
                            break
                        current_file = next_out
                    
                    if current_file.exists():
                        current_file.unlink()
                else:
                    if out_file.exists():
                        out_file.unlink()

    # Write to CSV
    if results:
        keys = results[0].keys()
        with open(output_csv, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=keys)
            writer.writeheader()
            writer.writerows(results)
        logging.info(f"\nBenchmarking complete. Results saved to {output_csv}")
    else:
        logging.warning("No results to save.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CDR Benchmarking Suite - 10 Pillars")
    parser.add_argument("--malware", type=str, default="malware corpus", help="Directory containing malicious test files")
    parser.add_argument("--benign", type=str, default="benign corpus", help="Directory containing benign baseline files")
    parser.add_argument("--output", type=str, default="benchmark_results.csv", help="Output CSV file path")
    args = parser.parse_args()
    
    run_benchmark(Path(args.malware), Path(args.benign), Path(args.output))
