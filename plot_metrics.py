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

    # Filter for standard mode for basic performance charts
    df_std = df[df["mode"] == "Standard"]

    # Set aesthetic style
    sns.set_theme(style="whitegrid")

    # 1. Processing Time vs Graph Size (Nodes + Edges)
    plt.figure(figsize=(10, 6))
    df_std["total_graph_size"] = df_std["initial_nodes"] + df_std["initial_edges"]
    sns.regplot(data=df_std, x="total_graph_size", y="processing_time_ms", color="b", scatter_kws={'alpha':0.6})
    plt.title("Processing Time vs. Total Graph Size ($O(V+E)$)")
    plt.xlabel("Graph Size (Nodes + Edges)")
    plt.ylabel("Processing Time (ms)")
    plt.tight_layout()
    plt.savefig(output_dir / "time_vs_graph_size.png", dpi=300)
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
    plt.savefig(output_dir / "ram_utilization.png", dpi=300)
    plt.close()

    # 3. Ablation Study: Orphan Node Cleanup (File Size Impact)
    plt.figure(figsize=(10, 6))
    # Compare Final Size between Standard and Ablation_NoGC
    df_ablation_gc = df[df["mode"].isin(["Standard", "Ablation_NoGC"])]
    sns.barplot(data=df_ablation_gc, x="filename", y="final_size_bytes", hue="mode", palette="Set2")
    plt.title("Ablation Study: Impact of Reachability Sweep on Final File Size")
    plt.xlabel("Sample File")
    plt.ylabel("Final File Size (Bytes)")
    plt.xticks(rotation=45, ha="right")
    plt.tight_layout()
    plt.savefig(output_dir / "ablation_gc_size.png", dpi=300)
    plt.close()

    print(f"Plots successfully generated in: {output_dir.absolute()}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Plot CDR Benchmarking Metrics")
    parser.add_argument("--csv", type=str, default="benchmark_results.csv", help="Path to the benchmark results CSV")
    parser.add_argument("--outdir", type=str, default="benchmark_plots", help="Directory to save the plots")
    args = parser.parse_args()
    
    generate_plots(Path(args.csv), Path(args.outdir))
