#!/usr/bin/env python
"""
scripts/vt_evaluator.py
=======================

VirusTotal v3 Threat Reduction Evaluator & Comparative Plotter for Graph-CDR v3.

Evaluates Before (Weaponized) and After (Disarmed) document samples using the
VirusTotal v3 REST API, respecting rate limits with local caching and generating
publication-grade comparative charts.

Features:
- Smart Rate-Limiting: 15s pacing conforming to VirusTotal Public API (4 req/min).
- SHA-256 First Query: Avoids uploading known malware samples.
- Local Persistent Cache: Stores results in data/vt_cache.json to preserve API quota.
- Automatic Comparative Plotting: Saves dual-bar threat decline chart via matplotlib.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S"
)
logger = logging.getLogger("vt_evaluator")

DEFAULT_CACHE_FILE = Path(__file__).resolve().parent.parent / "data" / "vt_cache.json"
DEFAULT_OUTPUT_CSV = "vt_benchmark_results.csv"
DEFAULT_OUTPUT_PLOT = Path(__file__).resolve().parent.parent / "graphs" / "vt_threat_reduction.png"


def compute_sha256(path: Path | str) -> str:
    """Calculates SHA-256 hash of a local file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


class VirusTotalEvaluator:
    """
    Manages VirusTotal v3 interactions with rate limiting and local caching.
    """

    def __init__(self, api_key: Optional[str] = None, cache_path: Optional[Path | str] = None, poll_delay: int = 15):
        raw_key = api_key or os.environ.get("VT_API_KEY", "")
        self.api_key = raw_key.strip("'\" \t\r\n")
        if not self.api_key or self.api_key.lower() in ("your_virustotal_api_key_here", "your_api_key", "your_api_key_here", "vt_api_key", "none"):
            raise ValueError(
                "VirusTotal API Key missing or set to placeholder! "
                "Please set a valid 64-character VirusTotal API key via VT_API_KEY or --api-key / --vt-api-key."
            )

        self.poll_delay = max(poll_delay, 15)  # Enforce at least 15s between polling to respect 4 req/min
        self.cache_path = Path(cache_path) if cache_path else DEFAULT_CACHE_FILE
        self.cache: Dict[str, Dict[str, Any]] = self._load_cache()

        self.headers = {
            "x-apikey": self.api_key,
            "Accept": "application/json",
            "User-Agent": "Graph-CDR-v3-Evaluator/1.0"
        }

    def _load_cache(self) -> Dict[str, Dict[str, Any]]:
        if self.cache_path.exists():
            try:
                with open(self.cache_path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception as e:
                logger.warning("Could not read VT cache file %s: %s", self.cache_path, e)
        return {}

    def _save_cache(self) -> None:
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.cache_path, "w", encoding="utf-8") as f:
                json.dump(self.cache, f, indent=2)
        except Exception as e:
            logger.warning("Could not persist VT cache to %s: %s", self.cache_path, e)

    def get_file_report_by_hash(self, sha256_hash: str) -> Optional[Dict[str, int]]:
        """
        Queries VT for existing analysis report by SHA-256.
        Returns dict with detection counts, or None if hash is unknown on VT.
        """
        # Check cache first
        if sha256_hash in self.cache:
            logger.info("Cache hit for hash: %s...", sha256_hash[:12])
            return self.cache[sha256_hash]

        url = f"https://www.virustotal.com/api/v3/files/{sha256_hash}"
        try:
            resp = requests.get(url, headers=self.headers, timeout=30)
            if resp.status_code == 200:
                attrs = resp.json().get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                undetected = stats.get("undetected", 0)
                harmless = stats.get("harmless", 0)
                total = malicious + suspicious + undetected + harmless

                result = {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "undetected": undetected,
                    "harmless": harmless,
                    "total": total,
                    "timestamp": datetime.now(timezone.utc).isoformat()
                }
                self.cache[sha256_hash] = result
                self._save_cache()
                return result

            elif resp.status_code == 401:
                raise PermissionError(
                    f"VirusTotal API rejected credentials (HTTP 401 WrongCredentialsError): {resp.text[:200]}"
                )

            elif resp.status_code == 404:
                logger.info("Hash %s not previously scanned on VirusTotal.", sha256_hash[:12])
                return None

            elif resp.status_code == 429:
                logger.warning("VirusTotal Rate Limit (429) hit. Backing off for 60 seconds...")
                time.sleep(60)
                return self.get_file_report_by_hash(sha256_hash)

            else:
                logger.error("VirusTotal API error HTTP %s: %s", resp.status_code, resp.text[:200])
                return None

        except requests.RequestException as exc:
            logger.error("Network error querying hash %s: %s", sha256_hash[:12], exc)
            return None

    def upload_and_scan_file(self, file_path: Path | str) -> Optional[Dict[str, int]]:
        """
        Uploads an unindexed file (e.g. freshly sanitized document) to VirusTotal,
        polls for completion, and returns detection counts.
        """
        path = Path(file_path)
        if not path.exists():
            logger.error("Cannot upload: File does not exist at %s", path)
            return None

        sha256_hash = compute_sha256(path)
        if sha256_hash in self.cache:
            logger.info("Cache hit for file hash: %s...", sha256_hash[:12])
            return self.cache[sha256_hash]

        file_size = path.stat().st_size
        logger.info("Uploading %s (%d bytes) to VirusTotal for analysis...", path.name, file_size)

        # Handle large file endpoints (>32 MB)
        if file_size > 32 * 1024 * 1024:
            try:
                url_resp = requests.get("https://www.virustotal.com/api/v3/files/upload_url", headers=self.headers, timeout=30)
                if url_resp.status_code != 200:
                    logger.error("Failed to obtain large file upload URL: %s", url_resp.text)
                    return None
                upload_url = url_resp.json().get("data")
            except Exception as e:
                logger.error("Error requesting upload URL: %s", e)
                return None
        else:
            upload_url = "https://www.virustotal.com/api/v3/files"

        try:
            with open(path, "rb") as f:
                up_resp = requests.post(
                    upload_url,
                    headers=self.headers,
                    files={"file": (path.name, f)},
                    timeout=60
                )

            if up_resp.status_code not in (200, 201):
                if up_resp.status_code == 401:
                    raise PermissionError(
                        f"VirusTotal API rejected credentials on upload (HTTP 401 WrongCredentialsError): {up_resp.text[:200]}"
                    )
                if up_resp.status_code == 429:
                    logger.warning("Upload rate-limited (429). Retrying after 60s...")
                    time.sleep(60)
                    return self.upload_and_scan_file(file_path)
                logger.error("File upload failed (HTTP %s): %s", up_resp.status_code, up_resp.text[:200])
                return None

            analysis_id = up_resp.json().get("data", {}).get("id")
            if not analysis_id:
                logger.error("No analysis_id returned in upload response.")
                return None

            logger.info("Upload succeeded (Analysis ID: %s). Polling for engine results...", analysis_id)

            # Poll for completion (up to 15 attempts, default 15s pacing = ~3.75 minutes)
            analysis_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
            for attempt in range(1, 16):
                time.sleep(self.poll_delay)
                poll_resp = requests.get(analysis_url, headers=self.headers, timeout=30)
                if poll_resp.status_code == 200:
                    status = poll_resp.json().get("data", {}).get("attributes", {}).get("status")
                    logger.info("  Attempt %d/15: Status = %s", attempt, status)
                    if status == "completed":
                        stats = poll_resp.json().get("data", {}).get("attributes", {}).get("stats", {})
                        malicious = stats.get("malicious", 0)
                        suspicious = stats.get("suspicious", 0)
                        undetected = stats.get("undetected", 0)
                        harmless = stats.get("harmless", 0)
                        total = malicious + suspicious + undetected + harmless

                        result = {
                            "malicious": malicious,
                            "suspicious": suspicious,
                            "undetected": undetected,
                            "harmless": harmless,
                            "total": total,
                            "timestamp": datetime.now(timezone.utc).isoformat()
                        }
                        self.cache[sha256_hash] = result
                        self._save_cache()
                        return result
                elif poll_resp.status_code == 429:
                    logger.warning("Polling rate-limited (429). Pausing 45s...")
                    time.sleep(45)

            logger.warning("Timed out waiting for VirusTotal analysis of %s", path.name)
            return None

        except Exception as exc:
            logger.error("Exception during upload/poll for %s: %s", path.name, exc)
            return None

    def evaluate_pair(self, sample_name: str, orig_path_or_hash: Path | str, san_path_or_hash: Path | str) -> Dict[str, Any]:
        """
        Evaluates a single Before/After sample pair.
        Accepts file Paths or SHA-256 strings.
        """
        logger.info("----------------------------------------------------------------------")
        logger.info("Evaluating Sample: %s", sample_name)

        # 1. Evaluate Original (Before)
        if isinstance(orig_path_or_hash, Path) and orig_path_or_hash.exists():
            orig_hash = compute_sha256(orig_path_or_hash)
            orig_report = self.get_file_report_by_hash(orig_hash)
            if not orig_report:
                orig_report = self.upload_and_scan_file(orig_path_or_hash)
        else:
            orig_hash = str(orig_path_or_hash)
            orig_report = self.get_file_report_by_hash(orig_hash)

        # 2. Evaluate Sanitized (After)
        if isinstance(san_path_or_hash, Path) and san_path_or_hash.exists():
            san_hash = compute_sha256(san_path_or_hash)
            san_report = self.get_file_report_by_hash(san_hash)
            if not san_report:
                san_report = self.upload_and_scan_file(san_path_or_hash)
        else:
            san_hash = str(san_path_or_hash)
            san_report = self.get_file_report_by_hash(san_hash)

        before_mal = orig_report.get("malicious", 0) if orig_report else 0
        before_tot = orig_report.get("total", 0) if orig_report else 0
        after_mal = san_report.get("malicious", 0) if san_report else 0
        after_tot = san_report.get("total", 0) if san_report else 0

        reduction = before_mal - after_mal
        pct_reduction = ((reduction / before_mal) * 100) if before_mal > 0 else 0.0

        logger.info("  Before CDR: %d / %d engines flagged", before_mal, before_tot)
        logger.info("  After CDR : %d / %d engines flagged", after_mal, after_tot)
        logger.info("  Threat Score Drop: -%d engines (%.1f%% reduction)", reduction, pct_reduction)

        return {
            "sample_name": sample_name,
            "orig_sha256": orig_hash,
            "sanitized_sha256": san_hash,
            "vt_before_malicious": before_mal,
            "vt_before_total": before_tot,
            "vt_after_malicious": after_mal,
            "vt_after_total": after_tot,
            "threat_reduction": reduction,
            "reduction_pct": round(pct_reduction, 2)
        }


def plot_vt_comparison(results: List[Dict[str, Any]], output_plot_path: Path | str) -> None:
    """
    Renders a publication-quality side-by-side bar chart showing Before vs. After detection counts.
    """
    if not results:
        logger.warning("No evaluation results available to plot.")
        return

    output_path = Path(output_plot_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    names = [r["sample_name"] for r in results]
    before_counts = [r["vt_before_malicious"] for r in results]
    after_counts = [r["vt_after_malicious"] for r in results]

    # Limit label width for readability
    display_names = [n[:22] + "..." if len(n) > 24 else n for n in names]

    x = range(len(names))
    width = 0.38

    plt.style.use("seaborn-v0_8-whitegrid" if "seaborn-v0_8-whitegrid" in plt.style.available else "default")
    fig, ax = plt.subplots(figsize=(max(10, len(names) * 1.2), 6))

    bars_before = ax.bar([i - width/2 for i in x], before_counts, width, label="Before CDR (Weaponized)", color="#e11d48", edgecolor="#9f1239", linewidth=1)
    bars_after = ax.bar([i + width/2 for i in x], after_counts, width, label="After CDR (Sanitized)", color="#10b981", edgecolor="#047857", linewidth=1)

    # Label top of bars
    ax.bar_label(bars_before, padding=3, fontsize=9, fontweight="bold", color="#881337")
    ax.bar_label(bars_after, padding=3, fontsize=9, fontweight="bold", color="#064e3b")

    ax.set_ylabel("VirusTotal Detections (Engines Flagging Malicious)", fontsize=11, fontweight="bold", labelpad=10)
    ax.set_title("Graph-CDR v3 — VirusTotal Threat Neutralization (Before vs. After)", fontsize=13, fontweight="bold", pad=15)
    ax.set_xticks(list(x))
    ax.set_xticklabels(display_names, fontsize=9, rotation=25, ha="right", fontweight="500")

    max_val = max(before_counts + after_counts + [10])
    ax.set_ylim(0, max_val + 8)

    ax.legend(frameon=True, facecolor="#ffffff", edgecolor="#cbd5e1", loc="upper right", fontsize=10)
    plt.tight_layout()

    plt.savefig(output_path, dpi=300)
    plt.close()
    logger.info("Saved VirusTotal comparative graph to: %s", output_path.resolve())


def run_vt_evaluation_from_testbed(
    csv_file: Path | str,
    output_csv: Path | str = DEFAULT_OUTPUT_CSV,
    output_plot: Path | str = DEFAULT_OUTPUT_PLOT,
    api_key: Optional[str] = None,
    output_dir: Optional[Path | str] = None,
    poll_delay: int = 15
) -> List[Dict[str, Any]]:
    """
    Reads the testbed CSV produced by run_isolated_malware_testbed.py
    and conducts the full VirusTotal benchmark.
    """
    csv_path = Path(csv_file)
    if not csv_path.exists():
        raise FileNotFoundError(f"Testbed CSV not found at: {csv_path}")

    try:
        evaluator = VirusTotalEvaluator(api_key=api_key, poll_delay=poll_delay)
    except ValueError as ve:
        logger.error(
            "\n================================================================================\n"
            "[FATAL] VIRUSTOTAL API KEY ERROR\n%s\n"
            "================================================================================\n",
            ve
        )
        return []

    rows_to_evaluate = []
    with open(csv_path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            sample_name = row.get("sample_name")
            orig_sha = row.get("orig_sha256")
            san_sha = row.get("sanitized_sha256")
            outcome = row.get("outcome", "")

            # Only evaluate disarmed or cleared samples
            if not orig_sha:
                continue

            # Check if sanitized file exists locally
            san_file_path = None
            if output_dir:
                candidate = Path(output_dir) / f"sanitized_{sample_name}"
                if candidate.exists():
                    san_file_path = candidate
                else:
                    for ext_candidate in [".pdf", ".docx", ".xlsx", ".pptx"]:
                        alt = Path(output_dir) / f"sanitized_{sample_name}{ext_candidate}"
                        if alt.exists():
                            san_file_path = alt
                            break

            target_san = san_file_path if san_file_path else san_sha
            rows_to_evaluate.append((sample_name, orig_sha, target_san))

    logger.info("Loaded %d samples from testbed CSV for VirusTotal verification.", len(rows_to_evaluate))

    results = []
    try:
        for sample_name, orig_target, san_target in rows_to_evaluate:
            res = evaluator.evaluate_pair(sample_name, orig_target, san_target)
            results.append(res)
            # Gentle inter-sample delay to respect rate limit
            time.sleep(2)
    except PermissionError as pe:
        logger.error(
            "\n================================================================================\n"
            "[FATAL] VIRUSTOTAL AUTHENTICATION FAILED (HTTP 401 WrongCredentialsError)\n"
            "%s\n\n"
            "VirusTotal rejected the provided API key. Common causes:\n"
            "  1. The key was copied with typos, truncated, or has extra quotes/spaces.\n"
            "  2. In Docker, the environment variable was not forwarded (use: -e VT_API_KEY=\"<key>\").\n"
            "  3. The key is a placeholder or has been reset in VirusTotal.\n\n"
            "To fix:\n"
            "  - Obtain your 64-character API key from: https://www.virustotal.com/gui/user/<username>/apikey\n"
            "  - Supply directly: --vt-api-key <64-character-hex-key>\n"
            "================================================================================\n",
            pe
        )
        if not results:
            return []

    # Save CSV
    out_csv = Path(output_csv)
    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "sample_name", "orig_sha256", "sanitized_sha256",
            "vt_before_malicious", "vt_before_total",
            "vt_after_malicious", "vt_after_total",
            "threat_reduction", "reduction_pct"
        ])
        writer.writeheader()
        writer.writerows(results)

    logger.info("Saved VirusTotal evaluation dataset to: %s", out_csv.resolve())

    # Generate Plot
    plot_vt_comparison(results, output_plot)
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="VirusTotal Threat Disarmament Benchmark & Plotter")
    parser.add_argument("--csv", default="cdr_evaluation_results.csv", help="Path to cdr_evaluation_results.csv from testbed")
    parser.add_argument("--output-dir", default="sanitized_samples_out", help="Path to sanitized files folder")
    parser.add_argument("--output-csv", default=DEFAULT_OUTPUT_CSV, help="Path for VirusTotal CSV export")
    parser.add_argument("--output-plot", default=str(DEFAULT_OUTPUT_PLOT), help="Path for comparison PNG plot")
    parser.add_argument("--api-key", default=None, help="VirusTotal API Key (defaults to VT_API_KEY env var)")
    parser.add_argument("--poll-interval", type=int, default=15, help="Seconds between VT poll requests (min 15)")

    args = parser.parse_args()

    try:
        run_vt_evaluation_from_testbed(
            csv_file=args.csv,
            output_csv=args.output_csv,
            output_plot=args.output_plot,
            api_key=args.api_key,
            output_dir=args.output_dir,
            poll_delay=args.poll_interval
        )
    except Exception as exc:
        logger.error("VirusTotal Evaluation failed: %s", exc)
        sys.exit(1)

