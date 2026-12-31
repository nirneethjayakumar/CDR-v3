"""
app.py — Main Flask Web Application for Content Disarm & Reconstruction (CDR).

Implements multi-user architecture with Flask-Login session management,
per-user isolated storage workspaces, ownership verification, complete history
deletion/clearing, and research evaluation analytics.
"""

from __future__ import annotations

import csv
import io
import logging
import os
import secrets
from collections import Counter
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import urlparse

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
    clear_user_audit_logs,
    clear_user_scan_history,
    delete_user_scan,
    get_db,
    get_scan_signature,
    get_scan_stages,
    get_signature_by_hash,
    get_user_audit_logs,
    get_user_cdr_logs,
    get_user_detections,
    get_user_scan_by_id,
    get_user_scans,
    get_ioc_analytics_summary,
    get_ioc_frequency_list,
    get_ioc_trends_timeline,
    get_ioc_detail,
    update_ioc_reputation,
    init_db,
)
from decorators import user_scan_required, verify_scan_ownership
from rate_limiter import rate_limit
from sanitizer import compute_sha256
from scan_coordinator import ScanCoordinator
from signer import signer
from structured_logger import configure_structured_logging, log_audit_event

from security import sweep_orphaned_temp_files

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
# APP SETUP & CONFIG
# ======================================================
configure_structured_logging()

app = Flask(__name__)
_secret_key = os.environ.get("SECRET_KEY", "").strip()
if not _secret_key:
    if os.environ.get("CDR_ENV", "").lower() == "production" or os.environ.get("CDR_REQUIRE_SECRET_KEY") == "1":
        raise RuntimeError("SECRET_KEY environment variable must be set in production mode.")
    _secret_key = secrets.token_hex(32)
    logger.warning(
        "SECRET_KEY is not set; generated an ephemeral session key for this process. "
        "Set SECRET_KEY in the environment for persistent multi-worker sessions."
    )
app.secret_key = _secret_key
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50 MB payload cap
app.config["REMEMBER_COOKIE_DURATION"] = timedelta(days=30)
app.config["REMEMBER_COOKIE_REFRESH_EACH_REQUEST"] = True
_secure_cookies = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = _secure_cookies
app.config["REMEMBER_COOKIE_HTTPONLY"] = True
app.config["REMEMBER_COOKIE_SAMESITE"] = "Lax"
app.config["REMEMBER_COOKIE_SECURE"] = os.environ.get("REMEMBER_COOKIE_SECURE", "1" if _secure_cookies else "0") == "1"


def _is_safe_redirect_url(target: str | None) -> bool:
    """Allow only relative same-origin redirect paths (prevents open redirects)."""
    if not target:
        return False
    parsed = urlparse(target)
    return not parsed.scheme and not parsed.netloc and target.startswith("/") and not target.startswith("//")


def _csv_safe_cell(value: object) -> str:
    """Neutralize spreadsheet formula injection prefixes for CSV exports."""
    if value is None:
        return ""
    s = str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


@app.after_request
def _apply_security_headers(response: Response) -> Response:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; font-src 'self'; object-src 'self'; frame-ancestors 'self'; base-uri 'self'",
    )
    return response

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"
login_manager.login_message = "Please sign in to access your CDR workspace."
login_manager.login_message_category = "error"

scan_coordinator = ScanCoordinator()

IST = timezone(timedelta(hours=5, minutes=30))

@app.template_filter("to_ist")
def format_to_ist(ts_val) -> str:
    """
    Converts a UTC timestamp string or datetime object to Indian Standard Time (IST, UTC+05:30).
    Output format: YYYY-MM-DD HH:MM:SS IST
    """
    if not ts_val:
        return ""

    if isinstance(ts_val, datetime):
        if ts_val.tzinfo is None:
            ts_val = ts_val.replace(tzinfo=timezone.utc)
        return ts_val.astimezone(IST).strftime("%Y-%m-%d %H:%M:%S IST")

    ts_str = str(ts_val).strip()
    try:
        if "T" in ts_str:
            dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        else:
            clean_str = ts_str.split(".")[0]
            dt = datetime.strptime(clean_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)

        ist_dt = dt.astimezone(IST)
        return ist_dt.strftime("%Y-%m-%d %H:%M:%S IST")
    except Exception:
        return ts_str

# ======================================================
# INIT DATABASE & SWEEP TEMPORARY FILES
# ======================================================
db_path = get_base_dir() / "db" / "cdr.db"
init_db(db_path)
_users_root = get_base_dir() / "users"
if _users_root.is_dir():
    for _user_uploads in _users_root.glob("user_*/uploads"):
        sweep_orphaned_temp_files(_user_uploads, max_age_seconds=3600)


# ======================================================
# HEALTH & READINESS PROBES (UNAUTHENTICATED, UNTHROTTLED)
# ======================================================
@app.route("/healthz", methods=["GET"])
def healthz():
    """Liveness probe: confirms the web process is alive and serving HTTP."""
    return {"status": "ok", "service": "cdr-web"}, 200


@app.route("/readyz", methods=["GET"])
def readyz():
    """Readiness probe: verifies database connectivity and optional broker availability."""
    checks: dict[str, str] = {}
    healthy = True

    try:
        db = get_db()
        try:
            db.execute("SELECT 1").fetchone()
        finally:
            db.close()
        checks["database"] = "ok"
    except Exception as exc:
        logger.error("Readiness database check failed: %s", exc)
        checks["database"] = "error"
        healthy = False

    if os.environ.get("USE_RABBITMQ_WORKERS") == "1":
        if scan_coordinator.queue_manager.is_available():
            checks["rabbitmq"] = "ok"
        else:
            checks["rabbitmq"] = "unavailable"
            healthy = False
    else:
        checks["rabbitmq"] = "disabled"

    status_code = 200 if healthy else 503
    return {"status": "ready" if healthy else "degraded", "checks": checks}, status_code


@login_manager.user_loader
def load_user(user_id: str):
    """Flask-Login user loader callback."""
    if not user_id:
        return None
    db = get_db()
    try:
        return get_user_by_id(db, int(user_id))
    except Exception as exc:
        logger.warning("Failed to load user session for id=%s: %s", user_id, exc)
        return None
    finally:
        db.close()


# ======================================================
# AUTHENTICATION ROUTES
# ======================================================

@app.route("/login", methods=["GET", "POST"])
@rate_limit(limit=5, window_sec=60)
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
                log_audit_event(
                    stage="AUTHENTICATION",
                    operation="USER_LOGIN",
                    user_id=user.id,
                    severity="INFO",
                    status="SUCCESS",
                    metadata={"username": user.username},
                    ip_address=request.remote_addr,
                    db=db,
                )
                flash(f"Welcome back, {user.username}!", "success")
                next_page = request.args.get("next")
                if not _is_safe_redirect_url(next_page):
                    next_page = None
                return redirect(next_page or url_for("dashboard"))
            else:
                log_audit_event(
                    stage="AUTHENTICATION",
                    operation="USER_LOGIN_FAILED",
                    user_id=0,
                    severity="WARNING",
                    status="FAILED",
                    exception_details=err or "Invalid credentials",
                    metadata={"username_or_email": username_or_email},
                    ip_address=request.remote_addr,
                    db=db,
                )
                flash(err or "Invalid login credentials.", "error")
        finally:
            db.close()

    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
@rate_limit(limit=5, window_sec=60)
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
                log_audit_event(
                    stage="AUTHENTICATION",
                    operation="USER_REGISTER",
                    user_id=user.id,
                    severity="INFO",
                    status="SUCCESS",
                    metadata={"username": user.username, "email": email},
                    ip_address=request.remote_addr,
                    db=db,
                )
                flash("Registration successful! Please sign in with your credentials.", "success")
                return redirect(url_for("login"))
            else:
                log_audit_event(
                    stage="AUTHENTICATION",
                    operation="USER_REGISTER_FAILED",
                    user_id=0,
                    severity="WARNING",
                    status="FAILED",
                    exception_details=err or "Registration failed",
                    metadata={"username": username, "email": email},
                    ip_address=request.remote_addr,
                    db=db,
                )
                flash(err or "Failed to register account.", "error")
        finally:
            db.close()

    return render_template("register.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    user_id = current_user.id
    username = current_user.username
    logout_user()
    log_audit_event(
        stage="AUTHENTICATION",
        operation="USER_LOGOUT",
        user_id=user_id,
        severity="INFO",
        status="SUCCESS",
        metadata={"username": username},
        ip_address=request.remote_addr,
    )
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
# SOC THREAT ANALYTICS & IOC INTELLIGENCE DASHBOARD
# ======================================================
@app.route("/ioc")
@login_required
def ioc_dashboard():
    filters = {
        "ioc_type": request.args.get("ioc_type", "").strip() or None,
        "severity": request.args.get("severity", "").strip() or None,
        "doc_type": request.args.get("doc_type", "").strip() or None,
        "days": request.args.get("days", "").strip() or None,
        "q": request.args.get("q", "").strip() or None,
    }

    db = get_db()
    try:
        summary = get_ioc_analytics_summary(db, current_user.id, filters=filters)
        indicators = get_ioc_frequency_list(db, current_user.id, filters=filters)
        days_num = int(filters["days"]) if filters.get("days") and filters["days"].isdigit() else 30
        timeline = get_ioc_trends_timeline(db, current_user.id, days=days_num)
    finally:
        db.close()

    # Category distribution breakdown for Chart.js / Visualization
    cat_counts = Counter(ind["ioc_type"] for ind in indicators)
    sev_counts = Counter((ind["highest_severity"] or "INFORMATIONAL").upper() for ind in indicators)
    rep_counts = Counter(ind["reputation_status"] or "UNKNOWN" for ind in indicators)

    return render_template(
        "ioc.html",
        active_nav="ioc",
        summary=summary,
        indicators=indicators,
        timeline=timeline,
        filters=filters,
        cat_counts=dict(cat_counts),
        sev_counts=dict(sev_counts),
        rep_counts=dict(rep_counts),
    )


@app.route("/ioc/detail", methods=["GET", "POST"])
@app.route("/ioc/detail/<path:ioc_val>", methods=["GET", "POST"])
@login_required
def ioc_detail_view(ioc_val: str | None = None):
    val = ioc_val or request.args.get("value")
    if not val:
        flash("No Indicator of Compromise value specified.", "error")
        return redirect(url_for("ioc_dashboard"))

    db = get_db()
    try:
        if request.method == "POST":
            if getattr(current_user, "role", "USER").upper() != "ADMIN":
                flash("Only administrators can modify global IOC reputation records.", "error")
                log_audit_event(
                    stage="AUTHORIZATION",
                    operation="IOC_REPUTATION_UPDATE_DENIED",
                    user_id=current_user.id,
                    severity="WARNING",
                    status="FAILED",
                    metadata={"ioc_value": val},
                    ip_address=request.remote_addr,
                    db=db,
                )
                return redirect(url_for("ioc_detail_view", ioc_val=val))
            new_status = request.form.get("reputation_status", "UNKNOWN").upper()
            try:
                new_score = int(request.form.get("reputation_score", "0"))
            except ValueError:
                new_score = 0
            new_score = max(0, min(100, new_score))
            notes = request.form.get("notes", "").strip()
            ioc_type = request.form.get("ioc_type", "UNKNOWN")
            if new_status in ("UNKNOWN", "SUSPICIOUS", "MALICIOUS", "TRUSTED"):
                update_ioc_reputation(db, val, ioc_type, new_status, new_score, notes)
                flash(f"Updated IOC reputation for '{val}' to {new_status}.", "success")

        detail = get_ioc_detail(db, current_user.id, val)
    finally:
        db.close()

    if not detail:
        flash(f"Indicator '{val}' was not found in your workspace detection history.", "error")
        return redirect(url_for("ioc_dashboard"))

    return render_template("ioc_detail.html", active_nav="ioc", detail=detail)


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
        stages = get_scan_stages(db, scan_id, current_user.id)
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
        stages=stages,
        signer_can_sign=signer.can_sign,
        key_id=signer.key_id,
    )


@app.route("/scan/<int:scan_id>/provenance")
@login_required
@user_scan_required
def download_provenance(scan_id: int, scan_row=None):
    if not scan_row or not scan_row["provenance_json"]:
        flash("No provenance data available for this scan.", "error")
        return redirect(url_for("scan_detail", scan_id=scan_id))
        
    return Response(
        scan_row["provenance_json"],
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment;filename=scan_{scan_id}_provenance.json"}
    )


@app.route("/scan/<int:scan_id>/yara")
@login_required
@user_scan_required
def download_yara(scan_id: int, scan_row=None):
    if not scan_row or not scan_row["yara_rules"]:
        flash("No YARA rules available for this scan.", "error")
        return redirect(url_for("scan_detail", scan_id=scan_id))
        
    return Response(
        scan_row["yara_rules"],
        mimetype="text/plain",
        headers={"Content-Disposition": f"attachment;filename=scan_{scan_id}_threat_intel.yar"}
    )


# ======================================================
# AUDIT TRAIL DASHBOARD
# ======================================================
@app.route("/audit")
@login_required
def audit_logs_view():
    db = get_db()
    try:
        logs = get_user_audit_logs(db, current_user.id, limit=150)
    finally:
        db.close()

    return render_template("audit.html", active_nav="audit", logs=logs)


@app.route("/audit/clear", methods=["POST"])
@login_required
def clear_audit_logs():
    db = get_db()
    try:
        count = clear_user_audit_logs(db, current_user.id)
        log_audit_event(
            stage="AUDIT_LOGS",
            operation="CLEAR_AUDIT_TRAIL",
            user_id=current_user.id,
            severity="WARNING",
            status="SUCCESS",
            exception_details=f"User cleared {count} audit trail log records.",
            ip_address=request.remote_addr,
            db=db,
        )
        flash(f"Successfully cleared {count} audit log records.", "success")
    finally:
        db.close()

    return redirect(url_for("audit_logs_view"))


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
@rate_limit(limit=20, window_sec=60)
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
    if scan_row["detected_type"] != "PDF":
        flash("Inline preview is only supported for PDF documents.", "warning")
        return redirect(url_for("scan_detail", scan_id=scan_id))
    path = scan_row["input_path"]
    return send_file(path, mimetype="application/pdf")


@app.route("/view/sanitized/<int:scan_id>")
@login_required
@user_scan_required
def view_sanitized(scan_id: int, scan_row=None):
    if scan_row["detected_type"] != "PDF":
        flash("Inline preview is only supported for PDF documents.", "warning")
        return redirect(url_for("scan_detail", scan_id=scan_id))
    path = scan_row["output_path"]
    if not path or not os.path.isfile(path):
        flash("This document was quarantined and blocked; no sanitized preview is available.", "warning")
        return redirect(url_for("scan_detail", scan_id=scan_id))
    return send_file(path, mimetype="application/pdf")


# ======================================================
# SPLIT VIEW (PDF ONLY)
# ======================================================
@app.route("/split/<int:scan_id>")
@login_required
@user_scan_required
def split_view(scan_id: int, scan_row=None):
    path = scan_row["output_path"]
    if not path or not os.path.isfile(path):
        flash("This document was quarantined and blocked; no sanitized split view is available.", "warning")
        return redirect(url_for("scan_detail", scan_id=scan_id))
    return render_template("split.html", scan=scan_row)


# ======================================================
# UPLOAD FILES (PDF)
# ======================================================
@app.route("/upload", methods=["POST"])
@login_required
@rate_limit(limit=20, window_sec=60)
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
            ip_address=request.remote_addr,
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
@rate_limit(limit=20, window_sec=60)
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
            ip_address=request.remote_addr,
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
@rate_limit(limit=20, window_sec=60)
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

        ext = Path(orig_filename).suffix.lower()
        expected = "OOXML"

        result = scan_coordinator.scan(
            input_path=input_path,
            expected_category=expected,
            user_id=current_user.id,
            original_filename=orig_filename,
            ip_address=request.remote_addr,
        )

        if not result.success:
            logger.warning("Presentation/Document upload failed for %s: %s", orig_filename, result.error_message)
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
    if not path or not os.path.isfile(path):
        flash("This document was quarantined and blocked; no sanitized file was generated.", "warning")
        return redirect(url_for("dashboard"))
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
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(headers)
        yield buf.getvalue()
        buf.seek(0)
        buf.truncate(0)
        for r in rows:
            writer.writerow([_csv_safe_cell(r[h]) for h in headers])
            yield buf.getvalue()
            buf.seek(0)
            buf.truncate(0)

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

            removed = sum(1 for d in det if d["action"] in ("REMOVED", "DISARMED", "REWRITTEN", "Sanitized"))
            residual = sum(1 for d in det if d["action"] in ("Observed", "Preserved", "FOUND", "Informational"))
            total_objects = len(det)

            before = total_objects
            after = residual
            cdr = removed

            effectiveness = round((removed / total_objects) * 100, 2) if total_objects else 100.0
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
                "found": total_objects,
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

            r = sum(1 for d in det if d["action"] in ("REMOVED", "DISARMED", "REWRITTEN", "Sanitized"))
            residual = sum(1 for d in det if d["action"] in ("Observed", "Preserved", "FOUND", "Informational"))
            total = len(det)

            before.append(total)
            after.append(residual)
            found.append(total)
            removed.append(r)
    finally:
        db.close()

    user_graph_dir = get_user_graph_dir(current_user.id)
    generate_decline_graphs(before, after, found, removed, user_graph_dir)

    return render_template("decline.html", active_nav="decline", ts=int(datetime.now().timestamp()))


@app.route("/graphs/<path:filename>")
@login_required
def graphs(filename: str):
    user_graph_dir = get_user_graph_dir(current_user.id)
    file_path = user_graph_dir / secure_filename(filename)
    if not file_path.is_file():
        # Fallback to default empty graph if not yet generated
        generate_decline_graphs([], [], [], [], user_graph_dir)
    return send_file(file_path, max_age=0)


def generate_decline_graphs(before, after, found, removed, output_dir: Path):
    os.makedirs(output_dir, exist_ok=True)
    x1 = range(len(before))
    x2 = range(len(found))

    # FIGURE 1: Attack Surface Reduction
    fig1, ax1 = plt.subplots(figsize=(9, 5.4), dpi=300)
    ax1.plot(x1, before, label="Total Threat Objects (Before CDR)", color="red", linewidth=2.0, marker="o" if len(before) < 15 else "")
    ax1.plot(x1, after, label="Residual Indicators (Non-Executable)", color="green", linewidth=1.8, marker="s" if len(after) < 15 else "")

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
    ax2.plot(x2, found, label="Threats Detected", color="#e67e22", linewidth=2.4, linestyle="-", marker="o" if len(found) < 15 else "", alpha=0.9)
    ax2.plot(x2, removed, label="Threats Removed", color="#00bcd4", linewidth=1.8, linestyle="--", marker="s" if len(removed) < 15 else "", alpha=0.95)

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
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(headers)
        yield buf.getvalue()
        buf.seek(0)
        buf.truncate(0)
        for s in scans:
            det = det_map.get(s["id"], [])

            removed = sum(1 for d in det if d["action"] in ("REMOVED", "DISARMED", "REWRITTEN", "Sanitized"))
            residual = sum(1 for d in det if d["action"] in ("Observed", "Preserved", "FOUND", "Informational"))
            total = len(det)

            effectiveness = round((removed / total) * 100, 2) if total else 100.0
            ioc = sum(1 for d in det if d["item"] in ("Domain", "External IP"))

            alpha = 2
            beta = 1
            tau = 10
            R = (alpha * residual) + (beta * ioc)

            risk_class = "LOW" if R < tau else "HIGH"
            decision = "TRUSTED" if risk_class == "LOW" else "BLOCKED"

            row = [
                _csv_safe_cell(s["id"]),
                _csv_safe_cell(s["original_filename"]),
                _csv_safe_cell(os.path.splitext(s["original_filename"])[1].upper()),
                _csv_safe_cell(total),
                _csv_safe_cell(residual),
                _csv_safe_cell(removed),
                _csv_safe_cell(effectiveness),
                _csv_safe_cell(ioc),
                _csv_safe_cell(R),
                _csv_safe_cell(risk_class),
                _csv_safe_cell(decision),
            ]
            writer.writerow(row)
            yield buf.getvalue()
            buf.seek(0)
            buf.truncate(0)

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