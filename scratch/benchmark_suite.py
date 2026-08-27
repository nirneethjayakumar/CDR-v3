import time
import tracemalloc
import csv
import os
import sys
import uuid
import statistics
from pathlib import Path

# Ensure the root directory is in the path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from core_engine.ooxml.cdr_engine import OOXMLCDREngine
from core_engine.pdf.cdr_engine import PdfCDREngine

def run_benchmark(input_dir: str, output_csv: str, run_win32com: bool = False):
    """
    Automated benchmark harness for OOXML CDR Engine.
    Records Graph Build Time, Closure Time, Write Time, and Memory Overhead.
    """
    engine_ooxml = OOXMLCDREngine()
    engine_pdf = PdfCDREngine()
    
    input_path = Path(input_dir)
    if not input_path.exists() or not input_path.is_dir():
        print(f"Error: Directory {input_dir} does not exist.")
        return

    files_to_scan = list(input_path.glob("*.docx")) + list(input_path.glob("*.xlsx")) + list(input_path.glob("*.pptx")) + list(input_path.glob("*.pdf"))
    if not files_to_scan:
        print(f"No OOXML files found in {input_dir}")
        return

    print(f"Found {len(files_to_scan)} files to benchmark. Starting...")

    results = []
    
    for file_path in files_to_scan:
        print(f"Processing: {file_path.name}")
        
        # Temporary output path
        output_path = Path(f"scratch/benchmark_out_{uuid.uuid4().hex}_{file_path.name}")
        output_path.parent.mkdir(exist_ok=True, parents=True)
        
        # --- Memory Profiling Start ---
        tracemalloc.start()
        
        # --- 1. Graph Build Phase ---
        t0 = time.perf_counter()
        try:
            # Route to correct engine
            if file_path.suffix.lower() == ".pdf":
                # PDF Pipeline
                from pikepdf import Pdf
                with Pdf.open(str(file_path)) as pdf:
                    builder = engine_pdf.builder_cls(pdf) if hasattr(engine_pdf, 'builder_cls') else __import__('core_engine.pdf.builder', fromlist=['PdfGraphBuilder']).PdfGraphBuilder(pdf)
                    graph = builder.build()
                    t_build = (time.perf_counter() - t0) * 1000
                    
                    node_count = len(list(graph.node_ids()))
                    edge_count = len(graph.edges)
                    
                    t0 = time.perf_counter()
                    engine_pdf.engine.validator.validate(graph) if hasattr(engine_pdf.engine, 'validator') else None
                    plan = engine_pdf.engine.analyze(graph)
                    t_closure = (time.perf_counter() - t0) * 1000
                    
                    threats_removed = len(plan.operations)
                    
                    t0 = time.perf_counter()
                    writer = __import__('core_engine.pdf.writer', fromlist=['PdfWriter']).PdfWriter(pdf)
                    writer.apply_plan(plan)
                    writer.write(str(output_path))
                    t_write = (time.perf_counter() - t0) * 1000
            else:
                # OOXML Pipeline
                graph = engine_ooxml._builder.build(str(file_path))
                t_build = (time.perf_counter() - t0) * 1000  # ms
                
                node_count = len(list(graph.node_ids()))
                edge_count = len(graph.edges)
                
                # --- 2. Closure / Analysis Phase ---
                t0 = time.perf_counter()
                engine_ooxml._validator.validate(graph)
                plan = engine_ooxml._engine.analyze(graph)
                t_closure = (time.perf_counter() - t0) * 1000  # ms
                
                threats_removed = len(plan.operations)
                
                # --- 3. Writer / Reconstruction Phase ---
                t0 = time.perf_counter()
                engine_ooxml._writer.write(file_path, plan, output_path)
                t_write = (time.perf_counter() - t0) * 1000  # ms
            
            success = True
            error_msg = ""
        except Exception as e:
            success = False
            error_msg = str(e)
            t_build, t_closure, t_write = 0, 0, 0
            node_count, edge_count, threats_removed = 0, 0, 0
            
        # --- Memory Profiling End ---
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        peak_mb = peak / 10**6
        
        # --- Zero-Corruption Interop Test (Optional) ---
        word_success = "N/A"
        if success and run_win32com and output_path.exists() and output_path.suffix == ".docx":
            try:
                import win32com.client
                word = win32com.client.Dispatch("Word.Application")
                word.Visible = False
                doc = word.Documents.Open(str(output_path.absolute()), ReadOnly=True)
                doc.Close(False)
                word.Quit()
                word_success = "PASS"
            except Exception as e:
                word_success = f"FAIL: {e}"
                
        # Clean up sanitized file to save space
        if output_path.exists():
            try:
                os.remove(output_path)
            except OSError:
                pass # Ignore if Windows Defender is scanning the file
            
        original_size = file_path.stat().st_size if file_path.exists() else 0
            
        results.append({
            "Filename": file_path.name,
            "Success": success,
            "Original_Size_Bytes": original_size,
            "Graph_Build_ms": round(t_build, 2),
            "Closure_ms": round(t_closure, 2),
            "Write_ms": round(t_write, 2),
            "Total_ms": round(t_build + t_closure + t_write, 2),
            "Peak_RAM_MB": round(peak_mb, 2),
            "Nodes": node_count,
            "Edges": edge_count,
            "Threats_Removed": threats_removed,
            "Word_Open_Success": word_success,
            "Error": error_msg
        })

    # Write Results to CSV
    csv_columns = ["Filename", "Success", "Original_Size_Bytes", "Graph_Build_ms", "Closure_ms", "Write_ms", "Total_ms", "Peak_RAM_MB", "Nodes", "Edges", "Threats_Removed", "Word_Open_Success", "Error"]
    try:
        with open(output_csv, 'w', newline='') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=csv_columns)
            writer.writeheader()
            for data in results:
                writer.writerow(data)
        print(f"\nBenchmarking complete! Results saved to {output_csv}")
    except IOError as e:
        print(f"CSV Write Error: {e}")

    # Print Statistical Summary
    successful_runs = [r for r in results if r["Success"]]
    if successful_runs:
        print("\n=== STATISTICAL SUMMARY (Successful Runs) ===")
        total_times = [r["Total_ms"] for r in successful_runs]
        ram_usages = [r["Peak_RAM_MB"] for r in successful_runs]
        nodes = [r["Nodes"] for r in successful_runs]
        
        print(f"Total Files Processed Successfully: {len(successful_runs)} / {len(results)}")
        
        if len(successful_runs) > 1:
            print("\nTotal Processing Time (ms):")
            print(f"  Median:  {statistics.median(total_times):.2f}")
            print(f"  P95:     {statistics.quantiles(total_times, n=20)[18]:.2f}")
            print(f"  Max:     {max(total_times):.2f}")
            
            print("\nPeak RAM Usage (MB):")
            print(f"  Median:  {statistics.median(ram_usages):.2f}")
            print(f"  P95:     {statistics.quantiles(ram_usages, n=20)[18]:.2f}")
            print(f"  Max:     {max(ram_usages):.2f}")
            
            print("\nGraph Complexity (Nodes):")
            print(f"  Median:  {statistics.median(nodes):.2f}")
            print(f"  Max:     {max(nodes):.2f}")
        else:
            print("Not enough successful runs to calculate statistics.")
    else:
        print("\nNo successful runs to analyze.")

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="OOXML CDR Automated Benchmark Suite")
    parser.add_argument("--dataset", required=True, help="Path to folder containing OOXML files (.docx, .xlsx, .pptx)")
    parser.add_argument("--output", default="benchmark_results.csv", help="Output CSV filename")
    parser.add_argument("--run-win32com", action="store_true", help="Run MS Word via win32com to verify file integrity (Windows Only)")
    args = parser.parse_args()
    
    run_benchmark(args.dataset, args.output, args.run_win32com)
