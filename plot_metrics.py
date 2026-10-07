import argparse
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from pathlib import Path

def generate_plots(csv_path: Path, output_dir: Path):
    if not csv_path.exists():
        print(f"Error: {csv_path} not found.")
        return

    output_dir.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(csv_path)

    # Set aesthetic style
    sns.set_theme(style="whitegrid")

    # ---------------------------------------------------------
    # PILLAR 1: Scalability
    # ---------------------------------------------------------
    df_std = df[df["mode"] == "Standard"]
    if not df_std.empty:
        # 1. Processing Time vs Graph Size (Nodes + Edges)
        plt.figure(figsize=(10, 6))
        df_std["total_graph_size"] = df_std["initial_nodes"] + df_std["initial_edges"]
        sns.regplot(data=df_std, x="total_graph_size", y="processing_time_ms", color="b", scatter_kws={'alpha':0.6})
        plt.title("Pillar 1: Processing Time vs. Total Graph Size ($O(V+E)$)")
        plt.xlabel("Graph Size (Nodes + Edges)")
        plt.ylabel("Processing Time (ms)")
        plt.tight_layout()
        plt.savefig(output_dir / "1_time_vs_graph_size.png", dpi=300)
        plt.close()

        # 2. Peak RAM vs Nodes and Edges
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(16, 6))
        sns.regplot(data=df_std, x="initial_nodes", y="peak_ram_mb", ax=ax1, color="g")
        ax1.set_title("Peak RAM vs. Nodes")
        ax1.set_xlabel("Initial Nodes")
        ax1.set_ylabel("Peak RAM (MB)")

        sns.regplot(data=df_std, x="initial_edges", y="peak_ram_mb", ax=ax2, color="m")
        ax2.set_title("Peak RAM vs. Edges")
        ax2.set_xlabel("Initial Edges")
        ax2.set_ylabel("Peak RAM (MB)")
        plt.tight_layout()
        plt.savefig(output_dir / "2_ram_utilization.png", dpi=300)
        plt.close()

    # ---------------------------------------------------------
    # PILLAR 3: Integrity & Usability
    # ---------------------------------------------------------
    # 7. Benign Dependency Loss
    df_benign = df[(df["mode"] == "Standard") & (df["corpus_type"] == "Benign")]
    if not df_benign.empty:
        plt.figure(figsize=(10, 6))
        df_benign["dependency_loss"] = df_benign["initial_edges"] - df_benign["final_edges"]
        sns.histplot(data=df_benign, x="dependency_loss", bins=10, color="teal")
        plt.title("Pillar 3: Legitimate Content Preservation (Benign Corpus)")
        plt.xlabel("Edges Lost During Sanitization (Should be 0)")
        plt.ylabel("File Count")
        plt.tight_layout()
        plt.savefig(output_dir / "3_benign_preservation.png", dpi=300)
        plt.close()

    # 8. Idempotency Stability (Pass 1 to 5)
    idempotent_modes = ["Standard", "Standard_Pass_2", "Standard_Pass_3", "Standard_Pass_4", "Standard_Pass_5"]
    df_idem = df[df["mode"].isin(idempotent_modes)]
    if not df_idem.empty:
        plt.figure(figsize=(12, 6))
        sns.lineplot(data=df_idem, x="mode", y="final_size_bytes", hue="filename", marker="o", legend=False)
        plt.title("Pillar 3: Idempotency Stability (5 Consecutive Passes)")
        plt.xlabel("Sanitization Pass")
        plt.ylabel("Final File Size (Bytes)")
        plt.tight_layout()
        plt.savefig(output_dir / "4_idempotency.png", dpi=300)
        plt.close()

    # ---------------------------------------------------------
    # PILLAR 4: Ablation Studies
    # ---------------------------------------------------------
    # Ablation A: Zero-Day Delta (Standard vs NoAllowlist)
    df_ablation_a = df[(df["mode"].isin(["Standard", "Ablation_NoAllowlist"])) & (df["corpus_type"] == "Malware")]
    if not df_ablation_a.empty:
        plt.figure(figsize=(10, 6))
        sns.barplot(data=df_ablation_a, x="filename", y="threats_found", hue="mode", palette="Set1")
        plt.title("Pillar 4: Ablation - Default-Deny vs Positive Selection (Zero-Day Catch Rate)")
        plt.xlabel("Malware Sample")
        plt.ylabel("Number of Threats Detected / Eradicated")
        plt.xticks(rotation=45, ha="right")
        plt.tight_layout()
        plt.savefig(output_dir / "5_ablation_allowlist.png", dpi=300)
        plt.close()

    # Ablation B: GC Impact
    df_ablation_gc = df[(df["mode"].isin(["Standard", "Ablation_NoGC"])) & (df["corpus_type"] == "Malware")]
    if not df_ablation_gc.empty:
        plt.figure(figsize=(10, 6))
        sns.barplot(data=df_ablation_gc, x="filename", y="final_size_bytes", hue="mode", palette="Set2")
        plt.title("Pillar 4: Ablation - Impact of Reachability Sweep (Garbage Collection)")
        plt.xlabel("Malware Sample")
        plt.ylabel("Final File Size (Bytes)")
        plt.xticks(rotation=45, ha="right")
        plt.tight_layout()
        plt.savefig(output_dir / "6_ablation_gc_size.png", dpi=300)
        plt.close()

    print(f"Plots successfully generated in: {output_dir.absolute()}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Plot CDR Benchmarking Metrics (10 Pillars)")
    parser.add_argument("--csv", type=str, default="benchmark_results.csv", help="Path to the benchmark results CSV")
    parser.add_argument("--outdir", type=str, default="benchmark_plots", help="Directory to save the plots")
    args = parser.parse_args()
    
    generate_plots(Path(args.csv), Path(args.outdir))
