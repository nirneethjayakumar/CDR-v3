from flask import Flask, render_template, request, send_file, Response
import sqlite3
import os
from werkzeug.utils import secure_filename
from pathlib import Path
from collections import Counter

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from scan_coordinator import ScanCoordinator
# from sanitizer import sanitize_pdf, sanitize_ppt_ooxml, detect_file_type
from db import init_db

# ======================================================
# APP SETUP
# ======================================================
app = Flask(__name__)
scan_coordinator = ScanCoordinator()

# ======================================================
# PATH CONFIG
# ======================================================
BASE_DIR = str(Path(os.environ.get("CDR_BASE_DIR", "/data")).resolve())
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
OUTPUT_DIR = os.path.join(BASE_DIR, "sanitized")
DB_DIR = os.path.join(BASE_DIR, "db")
DB_PATH = os.path.join(DB_DIR, "cdr.db")
GRAPH_DIR = os.path.join(BASE_DIR, "graphs")

os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(OUTPUT_DIR, exist_ok=True)
os.makedirs(DB_DIR, exist_ok=True)
os.makedirs(GRAPH_DIR, exist_ok=True)

# ======================================================
# INIT DATABASE
# ======================================================
init_db(DB_PATH)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# ======================================================
# DASHBOARD
# ======================================================
@app.route("/")
def dashboard():
    db = get_db()
    rows = db.execute("SELECT * FROM cdr_logs").fetchall()

    threat_data = Counter(r["threat_found"] for r in rows if r["threat_found"])
    action_data = Counter(r["action"] for r in rows if r["action"])
    risk_data = Counter(r["risk_level"] for r in rows)
    return render_template(
        "dashboard.html",
        active_nav="dashboard",
        rows=rows,
        threat_data=dict(threat_data),
        action_data=dict(action_data),
        risk_data=dict(risk_data),
    )


# ======================================================
# IOC DASHBOARD (FIXED FOR PPT/OOXML)
# ======================================================
@app.route("/ioc")
def ioc_dashboard():
    db = get_db()
    # Use the original cdr_logs table (PDF + OOXML) instead of cdr_logs_with_format
    rows = db.execute("SELECT domains, ips FROM cdr_logs").fetchall()

    domains, ips = Counter(), Counter()

    for r in rows:
        if r["domains"]:
            for d in r["domains"].split(","):
                domains[d.strip()] += 1
        if r["ips"]:
            for ip in r["ips"].split(","):
                ips[ip.strip()] += 1

    return render_template("ioc.html", active_nav="ioc", domains=domains, ips=ips)


# ======================================================
# SCAN DETAILS
# ======================================================
@app.route("/scan/<int:scan_id>")
def scan_detail(scan_id):
    db = get_db()
    scan = db.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    detections = db.execute("SELECT * FROM detections WHERE scan_id=?", (scan_id,)).fetchall()

    return render_template("scan.html", active_nav="dashboard", scan=scan, detections=detections)


# ======================================================
# FILE VIEWERS (PDF ONLY)
# ======================================================
@app.route("/view/original/<int:scan_id>")
def view_original(scan_id):
    db = get_db()
    path = db.execute("SELECT input_path FROM scans WHERE id=?", (scan_id,)).fetchone()["input_path"]
    return send_file(path, mimetype="application/pdf")


@app.route("/view/sanitized/<int:scan_id>")
def view_sanitized(scan_id):
    db = get_db()
    path = db.execute("SELECT output_path FROM scans WHERE id=?", (scan_id,)).fetchone()["output_path"]
    return send_file(path, mimetype="application/pdf")


# ======================================================
# SPLIT VIEW (PDF ONLY)
# ======================================================
@app.route("/split/<int:scan_id>")
def split_view(scan_id):
    db = get_db()
    scan = db.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    return render_template("split.html", scan=scan)


# ======================================================
# UPLOAD FILES (PDF)
# ======================================================
@app.route("/upload", methods=["POST"])
def upload_files():
    files = request.files.getlist("files")

    for f in files:
        safe_name = secure_filename(f.filename)
        input_path = os.path.join(UPLOAD_DIR, safe_name)

        f.save(input_path)

        if not os.path.exists(input_path):
            continue

        # ---- Trust the bytes, not the filename ----
        result = scan_coordinator.scan(input_path=input_path, expected_category="PDF")
        # detected = detect_file_type(input_path)
        if not result.success:
            print(f"[UPLOAD ERROR] {safe_name}: {result.error_message}")
            continue
        # if detected["category"] != "PDF":
        #     print(f"[REJECTED] '{safe_name}' was submitted as a PDF but magic-byte "
        #           f"inspection found category='{detected['category']}' "
        #           f"(subtype='{detected['subtype']}'). Discarding file without processing.")
        #     os.remove(input_path)
        #     continue

        # sanitize_pdf(input_path)
        print("[FIX1] Saved:", input_path)
        print("[FIX1] Exists:", os.path.exists(input_path))

    return "<script>location.href='/'</script>"


# ======================================================
# UPLOAD FOLDER (PDF)
# ======================================================
@app.route("/upload-folder", methods=["POST"])
def upload_folder():
    files = request.files.getlist("files")

    for f in files:
        safe_name = secure_filename(os.path.basename(f.filename))
        input_path = os.path.join(UPLOAD_DIR, safe_name)

        f.save(input_path)

        if not os.path.exists(input_path):
            continue

        # ---- Trust the bytes, not the filename ----
        # detected = detect_file_type(input_path)
        result = scan_coordinator.scan(input_path=input_path, expected_category="PDF")
        if not result.success:
            print(f"[UPLOAD ERROR] {safe_name}: {result.error_message}")
            continue
        # if detected["category"] != "PDF":
        #     print(f"[REJECTED] '{safe_name}' was submitted as a PDF but magic-byte "
        #           f"inspection found category='{detected['category']}' "
        #           f"(subtype='{detected['subtype']}'). Discarding file without processing.")
        #     os.remove(input_path)
        #     continue

        # sanitize_pdf(input_path)

    return "<script>location.href='/'</script>"


# ======================================================
# UPLOAD FILES (PPT / OOXML)
# ======================================================
@app.route("/upload-ppt", methods=["POST"])
def upload_ppt():
    files = request.files.getlist("files")

    for f in files:
        safe_name = secure_filename(f.filename)
        input_path = os.path.join(UPLOAD_DIR, safe_name)

        f.save(input_path)

        if not os.path.exists(input_path):
            continue

        # ---- Trust the bytes, not the filename ----
        result = scan_coordinator.scan(input_path=input_path, expected_category="OOXML")
        if not result.success:
            print(f"[UPLOAD ERROR] {safe_name}: {result.error_message}")
            continue
        # detected = detect_file_type(input_path)

        # if detected["category"] != "OOXML":
        #     print(f"[REJECTED] '{safe_name}' was submitted as an Office document but "
        #           f"magic-byte/container inspection found category='{detected['category']}' "
        #           f"(subtype='{detected['subtype']}'). Discarding file without processing. "
        #           f"(Legacy binary .doc/.ppt/.xls files are OLE compound files, not OOXML, "
        #           f"and are intentionally not supported by this pipeline.)")
        #     os.remove(input_path)
        #     continue

        # sanitize_ppt_ooxml(input_path)

    return "<script>location.href='/'</script>"


# ======================================================
# DOWNLOAD SANITIZED (PPT / OOXML)
# ======================================================
@app.route("/download/<int:scan_id>")
def download(scan_id):
    db = get_db()
    path = db.execute("SELECT output_path FROM scans WHERE id=?", (scan_id,)).fetchone()["output_path"]
    return send_file(path, as_attachment=True)


# ======================================================
# EXPORT CSV
# ======================================================
@app.route("/export")
def export_csv():
    db = get_db()
    rows = db.execute("SELECT * FROM cdr_logs").fetchall()

    headers = rows[0].keys() if rows else []

    def generate():
        yield ",".join(headers) + "\n"
        for r in rows:
            yield ",".join(str(r[h]) if r[h] else "" for h in headers) + "\n"

    return Response(
        generate(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=cdr_logs.csv"},
    )


# ======================================================
# CDR EVALUATION REPORT (INDUSTRY VALIDATION)
# ======================================================
@app.route("/evaluation")
def evaluation():
    db = get_db()
    scans = db.execute("SELECT * FROM scans ORDER BY scanned_at DESC").fetchall()

    report = []
    for s in scans:
        det = db.execute(
            "SELECT action, score, item FROM detections WHERE scan_id=?",
            (s["id"],),
        ).fetchall()

        # ---- ATTACK SURFACE METRICS (CORRECT CDR LOGIC) ----
        found = sum(1 for d in det if d["action"] == "FOUND")
        removed = sum(1 for d in det if d["action"] == "REMOVED")
        total_objects = found + removed

        before = total_objects  # attack surface before CDR
        after = found  # remaining attack surface
        cdr = removed  # neutralized objects

        effectiveness = round((removed / total_objects) * 100, 2) if total_objects else 0

        ioc = sum(1 for d in det if d["item"] in ("Domain", "External IP"))

        verdict = (
            "TRUSTED" if s["risk_level"] == "LOW"
            else "CAUTION" if s["risk_level"] == "MEDIUM"
            else "BLOCKED"
        )

        report.append({
            "id": s["id"],
            "file": s["original_filename"],
            "format": os.path.splitext(s["original_filename"])[1].upper(),
            "before": before,
            "after": after,
            "cdr": cdr,
            "effectiveness": effectiveness,
            "removed": removed,
            "found": found,
            "ioc": ioc,
            "risk": s["risk_level"],
            "verdict": verdict,
        })

    return render_template("evaluation.html", active_nav="evaluation", report=report)


# ======================================================
# CROSS-EVALUATION
# ======================================================
@app.route("/cross-evaluation")
def cross_evaluation():
    return render_template("cross_evaluation.html", active_nav="cross-evaluation")


# ======================================================
# DECLINE GRAPHS (ATTACK SURFACE DECLINE)
# ======================================================
@app.route("/decline")
def decline():
    db = get_db()
    scans = db.execute("SELECT id FROM scans ORDER BY id").fetchall()

    before, after, found, removed = [], [], [], []

    for s in scans:
        det = db.execute(
            "SELECT action FROM detections WHERE scan_id=?",
            (s["id"],),
        ).fetchall()

        f = sum(1 for d in det if d["action"] == "FOUND")
        r = sum(1 for d in det if d["action"] == "REMOVED")
        total = f + r

        before.append(total)  # attack surface before CDR
        after.append(f)  # remaining surface
        found.append(f)
        removed.append(r)

    # Generate matplotlib graphs (server-side, paper-safe)
    generate_decline_graphs(before, after, found, removed)

    return render_template("decline.html", active_nav="decline")


# ======================================================
# SERVE GENERATED GRAPH FILES
# ======================================================
@app.route("/graphs/<path:filename>")
def graphs(filename):
    return send_file(os.path.join(GRAPH_DIR, filename))


# ======================================================
# DECLINE GRAPH GENERATION (CLEAN, SINGLE SOURCE)
# ======================================================
def generate_decline_graphs(before, after, found, removed):

    x1 = range(len(before))
    x2 = range(len(found))

    # ==================================================
    # FIGURE 1: Attack Surface Reduction
    # ==================================================
    fig1, ax1 = plt.subplots(figsize=(9, 5.4), dpi=300)

    ax1.plot(x1, before, label="Total Threat Objects (Before CDR)", color="red")
    ax1.plot(x1, after, label="Residual Indicators (Non-Executable)", color="green")

    ax1.set_xlabel("Scan Index (Sequentially Processed Files)")
    ax1.set_ylabel("Number of Threat Objects")
    ax1.set_title("Attack Surface Reduction Over Time")
    ax1.legend()
    ax1.grid(True, linestyle="--", alpha=0.4)

    fig1.text(
        0.5, 0.02,
        "Figure 1. Attack surface reduction observed across sequentially processed files. "
        "The figure illustrates the decline in total exploitable objects after applying "
        "Content Disarm and Reconstruction (CDR), demonstrating effective neutralization "
        "of active threats while preserving non-executable forensic indicators.",
        ha="center", va="bottom", fontsize=9, wrap=True,
    )

    fig1.tight_layout(rect=[0, 0.08, 1, 1])
    fig1.savefig(os.path.join(GRAPH_DIR, "attack_surface_decline.png"))
    plt.close(fig1)

    # ==================================================
    # FIGURE 2: Threat Detection vs Neutralization
    # ==================================================
    fig2, ax2 = plt.subplots(figsize=(9, 5.4), dpi=300)

    ax2.plot(x2, found, label="Threats Detected", color="orange")
    ax2.plot(x2, removed, label="Threats Removed", color="cyan")

    ax2.set_xlabel("Scan Index (Sequentially Processed Files)")
    ax2.set_ylabel("Count of Threat Indicators")
    ax2.set_title("Threat Detection vs Neutralization Trend")
    ax2.legend()
    ax2.grid(True, linestyle="--", alpha=0.4)

    fig2.text(
        0.5, 0.02,
        "Figure 2. Threat detection versus neutralization trend in the proposed CDR system. "
        "The comparison highlights the number of detected threat indicators and the number "
        "of threats successfully removed, validating the operational effectiveness of "
        "the sanitization mechanism.",
        ha="center", va="bottom", fontsize=9, wrap=True,
    )

    fig2.tight_layout(rect=[0, 0.08, 1, 1])
    fig2.savefig(os.path.join(GRAPH_DIR, "threat_neutralization.png"))
    plt.close(fig2)


# ======================================================
# EVALUATION CSV EXPORT
# ======================================================
@app.route("/evaluation/download")
def download_evaluation():
    db = get_db()
    scans = db.execute("SELECT * FROM scans ORDER BY scanned_at DESC").fetchall()

    # ==============================
    # HEADERS (THESIS ALIGNED)
    # ==============================
    headers = [
        "File_ID", "Filename", "File_Type",
        "Ttotal", "Tresidual", "Tremoved",
        "SSR", "IOCcount", "Risk_Score",
        "Risk_Class", "Decision",
    ]

    def generate():
        yield ",".join(headers) + "\n"
        for s in scans:
            det = db.execute(
                "SELECT action, item FROM detections WHERE scan_id=?",
                (s["id"],),
            ).fetchall()

            # ==============================
            # CORE METRICS (AS PER EQUATIONS)
            # ==============================
            found = sum(1 for d in det if d["action"] == "FOUND")  # Tresidual
            removed = sum(1 for d in det if d["action"] == "REMOVED")  # Tremoved
            total = found + removed  # Ttotal

            # SSR (Sanitization Success Rate)
            effectiveness = round((removed / total) * 100, 2) if total else 0

            # IOC Count
            ioc = sum(1 for d in det if d["item"] in ("Domain", "External IP"))

            # ==============================
            # RISK SCORE CALCULATION (Eq 4.6)
            # ==============================
            alpha = 2  # Structural weight
            beta = 1  # IOC weight
            tau = 10  # Threshold

            R = (alpha * found) + (beta * ioc)

            # Risk Classification (Eq 4.7)
            risk_class = "LOW" if R < tau else "HIGH"

            # Delivery Decision (Eq 4.8)
            decision = "TRUSTED" if risk_class == "LOW" else "BLOCKED"

            # ==============================
            # FINAL CSV ROW
            # ==============================
            row = [
                str(s["id"]),
                s["original_filename"],
                os.path.splitext(s["original_filename"])[1].upper(),
                str(total),
                str(found),
                str(removed),
                str(effectiveness),
                str(ioc),
                str(R),
                risk_class,
                decision,
            ]

            yield ",".join(row) + "\n"

    return Response(
        generate(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=CDR_Evaluation_Report.csv"},
    )


# ======================================================
# RUN
# ======================================================
if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(debug=debug_mode, host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))