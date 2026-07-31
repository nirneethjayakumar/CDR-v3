"""
app.py — Main Flask Web Application for Content Disarm & Reconstruction (CDR).

Implements multi-user architecture with Flask-Login session management,
per-user isolated storage workspaces, ownership verification, complete history
deletion/clearing, and research evaluation analytics.
"""

from __future__ import annotations

import logging
import os
from collections import Counter
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from flask import (
    Flask,
    Response,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from flask_login import (
    LoginManager,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from werkzeug.utils import secure_filename

from auth import (
    authenticate_user,
    create_user,
    get_user_by_id,
)
from db import (
    clear_user_scan_history,
    delete_user_scan,
    get_db,
    get_scan_signature,
    get_signature_by_hash,
    get_user_cdr_logs,
    get_user_detections,
    get_user_iocs,
    get_user_scan_by_id,
    get_user_scans,
    init_db,
)
from decorators import user_scan_required, verify_scan_ownership
from sanitizer import compute_sha256
from scan_coordinator import ScanCoordinator
from signer import signer

from workspace import (
    clear_user_workspace_files,
    generate_unique_filename,
    get_base_dir,
    get_user_graph_dir,
    get_user_upload_dir,
    safe_delete_file,
)

logger = logging.getLogger(__name__)

# ======================================================
# APP SETUP & FLASK-LOGIN CONFIG
# ======================================================
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "cdr-secret-key-change-in-production-v3")

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"
login_manager.login_message = "Please sign in to access your CDR workspace."
login_manager.login_message_category = "error"

scan_coordinator = ScanCoordinator()

# ======================================================
# INIT DATABASE
# ======================================================
db_path = get_base_dir() / "db" / "cdr.db"
init_db(db_path)


@login_manager.user_loader
def load_user(user_id: str):
    """Flask-Login user loader callback."""
    db = get_db()
    try:
        return get_user_by_id(db, int(user_id))
    finally:
        db.close()


# ======================================================
# AUTHENTICATION ROUTES
# ======================================================

@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username_or_email = request.form.get("username_or_email", "")
        password = request.form.get("password", "")

        db = get_db()
        try:
            user, err = authenticate_user(db, username_or_email, password)
            if user:
                login_user(user, remember=True)
                flash(f"Welcome back, {user.username}!", "success")
                next_page = request.args.get("next")
                return redirect(next_page or url_for("dashboard"))
            else:
                flash(err or "Invalid login credentials.", "error")
        finally:
            db.close()

    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "")
        email = request.form.get("email", "")
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("register.html")

        db = get_db()
        try:
            user, err = create_user(db, username, email, password)
            if user:
                flash("Registration successful! Please sign in with your credentials.", "success")
                return redirect(url_for("login"))
            else:
                flash(err or "Failed to register account.", "error")
        finally:
            db.close()

    return render_template("register.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    flash("You have been signed out.", "success")
    return redirect(url_for("login"))


# ======================================================
# DASHBOARD
# ======================================================
@app.route("/")
@login_required
def dashboard():
    db = get_db()
    try:
        rows = get_user_cdr_logs(db, current_user.id)
    finally:
        db.close()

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
# IOC DASHBOARD
# ======================================================
@app.route("/ioc")
@login_required
def ioc_dashboard():
    db = get_db()
    try:
        rows = get_user_iocs(db, current_user.id)
    finally:
        db.close()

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
# SCAN DETAILS & VERIFICATION
# ======================================================
@app.route("/scan/<int:scan_id>")
@login_required
@user_scan_required
def scan_detail(scan_id: int, scan_row=None):
    db = get_db()
    try:
        detections = get_user_detections(db, scan_id, current_user.id)
        signature = get_scan_signature(db, scan_id, current_user.id)
    finally:
        db.close()

    verification = None
    if signature and scan_row and os.path.isfile(scan_row["output_path"]):
        out_sha256 = compute_sha256(scan_row["output_path"])
        verification = signer.verify_signature(
            sha256_hex=out_sha256,
            signature_b64=signature["signature_b64"],
        )

    return render_template(
        "scan.html",
        active_nav="dashboard",
        scan=scan_row,
        detections=detections,
        signature=signature,
        verification=verification,
        signer_can_sign=signer.can_sign,
        key_id=signer.key_id,
    )


@app.route("/scan/<int:scan_id>/verify", methods=["GET", "POST"])
@login_required
@user_scan_required
def verify_scan(scan_id: int, scan_row=None):
    db = get_db()
    try:
        signature = get_scan_signature(db, scan_id, current_user.id)
    finally:
        db.close()

    out_path = scan_row["output_path"]
    if not os.path.isfile(out_path):
        res = {
            "valid": False,
            "reason": "FILE_MISSING",
            "message": "Sanitized document file does not exist on disk.",
        }
        if request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.is_json:
            return res, 404
        flash(res["message"], "error")
        return redirect(url_for("scan_detail", scan_id=scan_id))

    current_sha256 = compute_sha256(out_path)
    sig_b64 = signature["signature_b64"] if signature else None
    result = signer.verify_signature(current_sha256, sig_b64)

    if request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.is_json:
        return result

    flash(f"Verification result: {result['message']}", "success" if result["valid"] else "error")
    return redirect(url_for("scan_detail", scan_id=scan_id))


@app.route("/verify", methods=["GET", "POST"])
def public_verify():
    result = None
    scanned_file_name = None

    if request.method == "POST":
        file = request.files.get("file")
        if file and file.filename:
            scanned_file_name = file.filename
            upload_dir = get_user_upload_dir(current_user.id if current_user.is_authenticated else 0)
            temp_path = upload_dir / f"verify_{generate_unique_filename(file.filename)}"
            file.save(temp_path)

            try:
                uploaded_sha256 = compute_sha256(temp_path)
                db = get_db()
                try:
                    sig_row = get_signature_by_hash(db, uploaded_sha256)
                finally:
                    db.close()

                if not sig_row:
                    result = {
                        "valid": False,
                        "reason": "NO_RECORD",
                        "message": "No official CDR signature record matches this document. The file may be unverified, modified, or not generated by this system.",
                        "sha256": uploaded_sha256,
                        "key_id": signer.key_id,
                    }
                else:
                    verify_res = signer.verify_signature(uploaded_sha256, sig_row["signature_b64"])
                    result = {
                        "valid": verify_res["valid"],
                        "reason": verify_res["reason"],
                        "message": verify_res["message"],
                        "sha256": uploaded_sha256,
                        "scan_id": sig_row["scan_id"],
                        "algorithm": sig_row["algorithm"],
                        "key_id": sig_row["key_id"],
                        "signed_at": sig_row["signed_at"],
                    }
            finally:
                safe_delete_file(temp_path)

    return render_template(
        "verify.html",
        active_nav="verify",
        result=result,
        scanned_file_name=scanned_file_name,
        signer_can_sign=signer.can_sign,
        key_id=signer.key_id,
        public_key_pem=signer.export_public_key_pem(),
    )



# ======================================================
# FILE VIEWERS (PDF ONLY)
# ======================================================
@app.route("/view/original/<int:scan_id>")
@login_required
@user_scan_required
def view_original(scan_id: int, scan_row=None):
    path = scan_row["input_path"]
    return send_file(path, mimetype="application/pdf")


@app.route("/view/sanitized/<int:scan_id>")
@login_required
@user_scan_required
def view_sanitized(scan_id: int, scan_row=None):
    path = scan_row["output_path"]
    return send_file(path, mimetype="application/pdf")


# ======================================================
# SPLIT VIEW (PDF ONLY)
# ======================================================
@app.route("/split/<int:scan_id>")
@login_required
@user_scan_required
def split_view(scan_id: int, scan_row=None):
    return render_template("split.html", scan=scan_row)


# ======================================================
# UPLOAD FILES (PDF)
# ======================================================
@app.route("/upload", methods=["POST"])
@login_required
def upload_files():
    files = request.files.getlist("files")
    upload_dir = get_user_upload_dir(current_user.id)

    for f in files:
        if not f or not f.filename:
            continue

        orig_filename = f.filename
        unique_name = generate_unique_filename(orig_filename)
        input_path = str(upload_dir / unique_name)

        f.save(input_path)

        if not os.path.exists(input_path):
            continue

        result = scan_coordinator.scan(
            input_path=input_path,
            expected_category="PDF",
            user_id=current_user.id,
            original_filename=orig_filename,
        )

        if not result.success:
            logger.warning("Upload failed for %s: %s", orig_filename, result.error_message)
            flash(f"Scan failed for {orig_filename}: {result.error_message}", "error")
            continue

    return redirect(url_for("dashboard"))


# ======================================================
# UPLOAD FOLDER (PDF)
# ======================================================
@app.route("/upload-folder", methods=["POST"])
@login_required
def upload_folder():
    files = request.files.getlist("files")
    upload_dir = get_user_upload_dir(current_user.id)

    for f in files:
        if not f or not f.filename:
            continue

        orig_filename = os.path.basename(f.filename)
        unique_name = generate_unique_filename(orig_filename)
        input_path = str(upload_dir / unique_name)

        f.save(input_path)

        if not os.path.exists(input_path):
            continue

        result = scan_coordinator.scan(
            input_path=input_path,
            expected_category="PDF",
            user_id=current_user.id,
            original_filename=orig_filename,
        )

        if not result.success:
            logger.warning("Folder upload failed for %s: %s", orig_filename, result.error_message)
            continue

    return redirect(url_for("dashboard"))


# ======================================================
# UPLOAD FILES (PPT / OOXML)
# ======================================================
@app.route("/upload-ppt", methods=["POST"])
@login_required
def upload_ppt():
    files = request.files.getlist("files")
    upload_dir = get_user_upload_dir(current_user.id)

    for f in files:
        if not f or not f.filename:
            continue

        orig_filename = f.filename
        unique_name = generate_unique_filename(orig_filename)
        input_path = str(upload_dir / unique_name)

        f.save(input_path)

        if not os.path.exists(input_path):
            continue

        result = scan_coordinator.scan(
            input_path=input_path,
            expected_category="OOXML",
            user_id=current_user.id,
            original_filename=orig_filename,
        )

        if not result.success:
            logger.warning("OOXML upload failed for %s: %s", orig_filename, result.error_message)
            flash(f"Scan failed for {orig_filename}: {result.error_message}", "error")
            continue

    return redirect(url_for("dashboard"))


# ======================================================
# DOWNLOAD SANITIZED (PPT / OOXML / PDF)
# ======================================================
@app.route("/download/<int:scan_id>")
@login_required
@user_scan_required
def download(scan_id: int, scan_row=None):
    path = scan_row["output_path"]
    return send_file(
        path,
        as_attachment=True,
        download_name=scan_row["sanitized_filename"],
    )


# ======================================================
# HISTORY MANAGEMENT: DELETE SINGLE SCAN
# ======================================================
@app.route("/scan/<int:scan_id>/delete", methods=["POST"])
@login_required
@user_scan_required
def delete_scan(scan_id: int, scan_row=None):
    db = get_db()
    try:
        scan_info = delete_user_scan(db, scan_id, current_user.id)
        if scan_info:
            safe_delete_file(scan_info["input_path"])
            safe_delete_file(scan_info["output_path"])
            flash(f"Scan #{scan_id} and associated files deleted.", "success")
        else:
            flash(f"Scan #{scan_id} could not be deleted.", "error")
    finally:
        db.close()

    return redirect(url_for("dashboard"))


# ======================================================
# HISTORY MANAGEMENT: CLEAR ALL SCAN HISTORY
# ======================================================
@app.route("/history/clear", methods=["POST"])
@login_required
def clear_history():
    db = get_db()
    try:
        deleted_paths = clear_user_scan_history(db, current_user.id)
        for item in deleted_paths:
            safe_delete_file(item["input_path"])
            safe_delete_file(item["output_path"])

        clear_user_workspace_files(current_user.id)
        flash(f"Scan history cleared ({len(deleted_paths)} records removed).", "success")
    finally:
        db.close()

    return redirect(url_for("dashboard"))


# ======================================================
# EXPORT CSV
# ======================================================
@app.route("/export")
@login_required
def export_csv():
    db = get_db()
    try:
        rows = get_user_cdr_logs(db, current_user.id)
    finally:
        db.close()

    headers = rows[0].keys() if rows else []

    def generate():
        yield ",".join(headers) + "\n"
        for r in rows:
            yield ",".join(str(r[h]) if r[h] else "" for h in headers) + "\n"

    return Response(
        generate(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment;filename=cdr_logs_user_{current_user.id}.csv"},
    )


# ======================================================
# CDR EVALUATION REPORT
# ======================================================
@app.route("/evaluation")
@login_required
def evaluation():
    db = get_db()
    try:
        scans = get_user_scans(db, current_user.id)
        report = []

        for s in scans:
            det = get_user_detections(db, s["id"], current_user.id)

            found = sum(1 for d in det if d["action"] == "FOUND")
            removed = sum(1 for d in det if d["action"] == "REMOVED")
            total_objects = found + removed

            before = total_objects
            after = found
            cdr = removed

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
    finally:
        db.close()

    return render_template("evaluation.html", active_nav="evaluation", report=report)


# ======================================================
# CROSS-EVALUATION
# ======================================================
@app.route("/cross-evaluation")
@login_required
def cross_evaluation():
    return render_template("cross_evaluation.html", active_nav="cross-evaluation")


# ======================================================
# DECLINE GRAPHS (ATTACK SURFACE DECLINE)
# ======================================================
@app.route("/decline")
@login_required
def decline():
    db = get_db()
    try:
        scans = get_user_scans(db, current_user.id)
        # Sort chronologically for trend graph
        scans_sorted = sorted(scans, key=lambda x: x["id"])

        before, after, found, removed = [], [], [], []

        for s in scans_sorted:
            det = get_user_detections(db, s["id"], current_user.id)

            f = sum(1 for d in det if d["action"] == "FOUND")
            r = sum(1 for d in det if d["action"] == "REMOVED")
            total = f + r

            before.append(total)
            after.append(f)
            found.append(f)
            removed.append(r)
    finally:
        db.close()

    user_graph_dir = get_user_graph_dir(current_user.id)
    generate_decline_graphs(before, after, found, removed, user_graph_dir)

    return render_template("decline.html", active_nav="decline")


@app.route("/graphs/<path:filename>")
@login_required
def graphs(filename: str):
    user_graph_dir = get_user_graph_dir(current_user.id)
    file_path = user_graph_dir / secure_filename(filename)
    if not file_path.is_file():
        # Fallback to default empty graph if not yet generated
        generate_decline_graphs([], [], [], [], user_graph_dir)
    return send_file(file_path)


def generate_decline_graphs(before, after, found, removed, output_dir: Path):
    os.makedirs(output_dir, exist_ok=True)
    x1 = range(len(before))
    x2 = range(len(found))

    # FIGURE 1: Attack Surface Reduction
    fig1, ax1 = plt.subplots(figsize=(9, 5.4), dpi=300)
    ax1.plot(x1, before, label="Total Threat Objects (Before CDR)", color="red", marker="o" if len(before) < 15 else "")
    ax1.plot(x1, after, label="Residual Indicators (Non-Executable)", color="green", marker="s" if len(after) < 15 else "")

    ax1.set_xlabel("Scan Index (Sequentially Processed Files)")
    ax1.set_ylabel("Number of Threat Objects")
    ax1.set_title("Attack Surface Reduction Over Time")
    ax1.legend()
    ax1.grid(True, linestyle="--", alpha=0.4)

    fig1.text(
        0.5, 0.02,
        "Figure 1. Attack surface reduction observed across sequentially processed files. "
        "Illustrates decline in exploitable objects after applying Content Disarm and Reconstruction (CDR).",
        ha="center", va="bottom", fontsize=9, wrap=True,
    )

    fig1.tight_layout(rect=[0, 0.08, 1, 1])
    fig1.savefig(output_dir / "attack_surface_decline.png")
    plt.close(fig1)

    # FIGURE 2: Threat Detection vs Neutralization
    fig2, ax2 = plt.subplots(figsize=(9, 5.4), dpi=300)
    ax2.plot(x2, found, label="Threats Detected", color="orange", marker="o" if len(found) < 15 else "")
    ax2.plot(x2, removed, label="Threats Removed", color="cyan", marker="s" if len(removed) < 15 else "")

    ax2.set_xlabel("Scan Index (Sequentially Processed Files)")
    ax2.set_ylabel("Count of Threat Indicators")
    ax2.set_title("Threat Detection vs Neutralization Trend")
    ax2.legend()
    ax2.grid(True, linestyle="--", alpha=0.4)

    fig2.text(
        0.5, 0.02,
        "Figure 2. Threat detection versus neutralization trend in the proposed CDR system. "
        "Validates operational effectiveness of sanitization mechanisms.",
        ha="center", va="bottom", fontsize=9, wrap=True,
    )

    fig2.tight_layout(rect=[0, 0.08, 1, 1])
    fig2.savefig(output_dir / "threat_neutralization.png")
    plt.close(fig2)


# ======================================================
# EVALUATION CSV EXPORT
# ======================================================
@app.route("/evaluation/download")
@login_required
def download_evaluation():
    db = get_db()
    try:
        scans = get_user_scans(db, current_user.id)
        det_map = {s["id"]: get_user_detections(db, s["id"], current_user.id) for s in scans}
    finally:
        db.close()

    headers = [
        "File_ID", "Filename", "File_Type",
        "Ttotal", "Tresidual", "Tremoved",
        "SSR", "IOCcount", "Risk_Score",
        "Risk_Class", "Decision",
    ]

    def generate():
        yield ",".join(headers) + "\n"
        for s in scans:
            det = det_map.get(s["id"], [])

            found = sum(1 for d in det if d["action"] == "FOUND")
            removed = sum(1 for d in det if d["action"] == "REMOVED")
            total = found + removed

            effectiveness = round((removed / total) * 100, 2) if total else 0
            ioc = sum(1 for d in det if d["item"] in ("Domain", "External IP"))

            alpha = 2
            beta = 1
            tau = 10
            R = (alpha * found) + (beta * ioc)

            risk_class = "LOW" if R < tau else "HIGH"
            decision = "TRUSTED" if risk_class == "LOW" else "BLOCKED"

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
        headers={"Content-Disposition": f"attachment;filename=CDR_Evaluation_Report_user_{current_user.id}.csv"},
    )


# ======================================================
# RUN
# ======================================================
if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(debug=debug_mode, host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))