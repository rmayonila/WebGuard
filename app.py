import csv
import json
import logging
import os
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps
from io import BytesIO, StringIO
from pathlib import Path

import click
import requests
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.utils import simpleSplit
from reportlab.pdfgen import canvas as pdf_canvas
from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    Response,
    session,
    url_for,
)
from flask_login import (
    LoginManager,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from sqlalchemy import func, inspect, or_, text
from werkzeug.security import check_password_hash, generate_password_hash

from heuristics import (
    RISK_WEIGHTS,
    analyze_url as analyze_submitted_url,
    assess_url_risk,
)
from models import (
    ANALYST_VERDICT_OPTIONS,
    AUDIT_VERDICTS,
    ArchivedAuditLog,
    LEGACY_ADMINISTRATOR_ROLE,
    LEGACY_VIEWER_ROLE,
    Notification,
    SECURITY_ANALYST_ROLE,
    SENIOR_REVIEW_APPROVED,
    SENIOR_REVIEW_FEEDBACK_REQUIRED,
    SENIOR_REVIEW_PENDING,
    SENIOR_REVIEW_RESUBMITTED,
    SENIOR_ANALYST_ROLE,
    UNREVIEWED_VERDICT,
    AuditLog,
    User,
    db,
)


BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
INSTANCE_DIR.mkdir(exist_ok=True)


def _secret_key():
    configured_key = os.environ.get("WEBGUARD_SECRET_KEY")
    if configured_key:
        return configured_key

    secret_file = INSTANCE_DIR / "secret.key"
    try:
        descriptor = os.open(
            secret_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
        )
    except FileExistsError:
        return secret_file.read_text(encoding="utf-8").strip()
    with os.fdopen(descriptor, "w", encoding="utf-8") as secret_stream:
        secret_stream.write(secrets.token_hex(32))
    return secret_file.read_text(encoding="utf-8").strip()


app = Flask(__name__, instance_path=str(INSTANCE_DIR))
app.config.update(
    SECRET_KEY=_secret_key(),
    SQLALCHEMY_DATABASE_URI=os.environ.get(
        "WEBGUARD_DATABASE_URL", "sqlite:///webguard.db"
    ),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    MAX_CONTENT_LENGTH=16 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)
db.init_app(app)

login_manager = LoginManager()
login_manager.login_view = "login"
login_manager.login_message_category = "info"
login_manager.init_app(app)

logger = logging.getLogger(__name__)

ACTIVE_VERDICT_LIMIT = 100


@login_manager.user_loader
def load_user(user_id):
    try:
        user = db.session.get(User, int(user_id))
        return user if user is not None and not user.is_suspended else None
    except (TypeError, ValueError):
        return None


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def password_meets_policy(password):
    return (
        len(password) >= 12
        and any(character.isupper() for character in password)
        and any(character.islower() for character in password)
        and any(character.isdigit() for character in password)
        and any(not character.isalnum() for character in password)
    )


def csrf_protected(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if request.method != "POST":
            return view(*args, **kwargs)
        submitted_token = request.form.get("csrf_token", "")
        session_token = session.get("csrf_token", "")
        if not session_token or not secrets.compare_digest(
            submitted_token, session_token
        ):
            abort(400, description="The form expired. Reload the page and try again.")
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated:
            return login_manager.unauthorized()
        if not current_user.is_administrator:
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def analyst_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated:
            return login_manager.unauthorized()
        if not current_user.can_access_analyst_tools:
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def security_analyst_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated:
            return login_manager.unauthorized()
        if not current_user.is_security_analyst:
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def _display_role_name(role):
    return "Junior Analyst" if role == SECURITY_ANALYST_ROLE else role


def _create_notification(recipient, event_type, message, audit_id=None):
    if recipient is None or recipient.is_suspended:
        return
    db.session.add(
        Notification(
            recipient_id=recipient.id,
            event_type=event_type,
            message=message,
            audit_id=audit_id,
        )
    )


def _notify_senior_team(event_type, message, audit_id=None, excluded_user_ids=None):
    excluded_user_ids = excluded_user_ids or set()
    recipients = User.query.filter_by(
        role=SENIOR_ANALYST_ROLE, is_suspended=False
    ).all()
    for recipient in recipients:
        if recipient.id not in excluded_user_ids:
            _create_notification(recipient, event_type, message, audit_id)


def _notifications_for_user(user):
    query = Notification.query.filter_by(recipient_id=user.id)
    if not user.is_administrator:
        query = query.outerjoin(AuditLog, Notification.audit_id == AuditLog.id).filter(
            Notification.event_type != "verdict_team",
            Notification.event_type != "account_team",
            or_(
                Notification.audit_id.is_(None),
                AuditLog.analyst_id == user.id,
            ),
        )
    return query


@app.context_processor
def inject_template_values():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    queue_count = 0
    notifications = []
    unread_notification_count = 0
    if current_user.is_authenticated and current_user.is_security_analyst:
        queue_query = AuditLog.query.filter(
            AuditLog.analyst_id == current_user.id,
            or_(
                AuditLog.verdict == UNREVIEWED_VERDICT,
                AuditLog.senior_review_status == SENIOR_REVIEW_FEEDBACK_REQUIRED,
            ),
        )
        queue_count = queue_query.count()
    if current_user.is_authenticated:
        notification_query = _notifications_for_user(current_user)
        unread_notification_count = notification_query.filter(
            Notification.read_at.is_(None)
        ).count()
        notifications = notification_query.order_by(
            Notification.created_at.desc(), Notification.id.desc()
        ).limit(10).all()
    return {
        "csrf_token": session["csrf_token"],
        "urlhaus_configured": bool(os.environ.get("URLHAUS_AUTH_KEY")),
        "virustotal_configured": bool(os.environ.get("VIRUSTOTAL_API_KEY")),
        "queue_count": queue_count,
        "notifications": notifications,
        "unread_notification_count": unread_notification_count,
    }


def lookup_urlhaus(hostname):
    """Query URLhaus for the hostname only; never fetch the submitted target."""
    auth_key = os.environ.get("URLHAUS_AUTH_KEY")
    if not auth_key:
        return {
            "status": "not_configured",
            "summary": "URLhaus lookup is not configured; no external query was made.",
        }

    try:
        response = requests.post(
            "https://urlhaus-api.abuse.ch/v1/host/",
            data={"host": hostname},
            headers={"Auth-Key": auth_key},
            timeout=(3.05, 6),
            allow_redirects=False,
        )
        response.raise_for_status()
        payload = response.json()
    except requests.exceptions.JSONDecodeError:
        logger.exception("URLhaus returned a non-JSON response")
        return {
            "status": "unavailable",
            "summary": "URLhaus returned an unreadable response; the lookup result is unknown.",
        }
    except requests.exceptions.RequestException:
        logger.exception("URLhaus request failed")
        return {
            "status": "unavailable",
            "summary": "URLhaus could not be reached; the lookup result is unknown.",
        }

    if not isinstance(payload, dict):
        logger.warning("URLhaus returned an unexpected response shape")
        return {
            "status": "unavailable",
            "summary": "URLhaus returned an unreadable response; the lookup result is unknown.",
        }
    query_status = payload.get("query_status")
    if query_status == "ok":
        url_records = payload.get("urls")
        if not isinstance(url_records, list):
            logger.warning("URLhaus response omitted its URL records")
            return {
                "status": "unavailable",
                "summary": "URLhaus returned an incomplete response; the lookup result is unknown.",
            }
        match_count = len(url_records)
        return {
            "status": "listed",
            "summary": (
                f"URLhaus lists {match_count} malware-associated URL(s) "
                "for this hostname."
            ),
        }
    if query_status == "no_results":
        return {
            "status": "not_listed",
            "summary": "URLhaus returned no known malware URLs for this hostname.",
        }

    logger.warning("URLhaus returned an unexpected query status: %r", query_status)
    return {
        "status": "unavailable",
        "summary": "URLhaus could not complete this lookup; the result is unknown.",
    }


def lookup_virustotal(hostname):
    """Query VirusTotal's domain report for the hostname only."""
    api_key = os.environ.get("VIRUSTOTAL_API_KEY")
    if not api_key:
        return {
            "status": "not_configured",
            "summary": "VirusTotal credentials are not configured; no external query was made.",
        }

    try:
        response = requests.get(
            f"https://www.virustotal.com/api/v3/domains/{hostname}",
            headers={"x-apikey": api_key},
            timeout=(3.05, 10),
            allow_redirects=False,
        )
        response.raise_for_status()
        payload = response.json()
    except requests.exceptions.JSONDecodeError:
        logger.exception("VirusTotal returned a non-JSON response")
        return {
            "status": "unavailable",
            "summary": "VirusTotal returned an unreadable response; the lookup result is unknown.",
        }
    except requests.exceptions.HTTPError as exc:
        status_code = exc.response.status_code if exc.response is not None else None
        if status_code == 404:
            return {
                "status": "not_listed",
                "summary": "VirusTotal has no report for this domain.",
            }
        logger.warning("VirusTotal returned HTTP status %r", status_code)
        return {
            "status": "unavailable",
            "summary": "VirusTotal could not complete this lookup; the result is unknown.",
        }
    except requests.exceptions.RequestException:
        logger.exception("VirusTotal request failed")
        return {
            "status": "unavailable",
            "summary": "VirusTotal could not be reached; the lookup result is unknown.",
        }

    attributes = payload.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats")
    if not isinstance(stats, dict):
        logger.warning("VirusTotal response omitted last_analysis_stats")
        return {
            "status": "unavailable",
            "summary": "VirusTotal returned an incomplete response; the lookup result is unknown.",
        }

    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)
    if malicious or suspicious:
        return {
            "status": "listed",
            "summary": (
                "VirusTotal reports "
                f"{malicious} malicious and {suspicious} suspicious "
                f"of {malicious + suspicious + harmless + undetected} vendor results."
            ),
        }
    return {
        "status": "not_listed",
        "summary": (
            "VirusTotal reports no malicious or suspicious vendor detections "
            f"({harmless} harmless, {undetected} undetected)."
        ),
    }


def lookup_threat_intelligence(hostname):
    results = (
        ("VirusTotal", lookup_virustotal(hostname)),
        ("URLhaus", lookup_urlhaus(hostname)),
    )
    statuses = {result["status"] for _, result in results}
    if "listed" in statuses:
        status = "listed"
    elif statuses == {"not_listed"}:
        status = "not_listed"
    elif statuses == {"not_configured"}:
        status = "not_configured"
    else:
        status = "unavailable"

    return {
        "status": status,
        "summary": " ".join(
            f"{provider}: {result['summary']}" for provider, result in results
        ),
    }


def migrate_database():
    """Add fields introduced after the starter SQLite schema was created."""
    inspector = inspect(db.engine)
    if "audit_log" not in inspector.get_table_names():
        return

    existing_columns = {
        column["name"] for column in inspector.get_columns("audit_log")
    }
    had_senior_review_status = "senior_review_status" in existing_columns
    existing_user_columns = {
        column["name"] for column in inspector.get_columns("user")
    }
    migrations = {
        "evidence_json": "TEXT NOT NULL DEFAULT '[]'",
        "reviewer_id": "INTEGER",
        "reviewed_at": "DATETIME",
        "senior_feedback": "TEXT",
        "feedback_by_id": "INTEGER",
        "feedback_at": "DATETIME",
        "senior_review_status": (
            "VARCHAR(30) NOT NULL DEFAULT 'PENDING'"
        ),
        "decision_history_json": "TEXT NOT NULL DEFAULT '[]'",
        "false_positive_categories_json": "TEXT NOT NULL DEFAULT '[]'",
    }
    with db.engine.begin() as connection:
        for column_name, definition in migrations.items():
            if column_name not in existing_columns:
                connection.execute(
                    text(
                        f"ALTER TABLE audit_log ADD COLUMN "
                        f"{column_name} {definition}"
                    )
                )
        if "is_suspended" not in existing_user_columns:
            connection.execute(
                text(
                    "ALTER TABLE user ADD COLUMN "
                    "is_suspended BOOLEAN NOT NULL DEFAULT 0"
                )
            )
        connection.execute(
            text(
                "UPDATE audit_log SET verdict = :unreviewed "
                "WHERE verdict IS NULL OR verdict = ''"
            ),
            {"unreviewed": UNREVIEWED_VERDICT},
        )
        connection.execute(
            text(
                "UPDATE user SET role = :role "
                "WHERE role IS NULL OR role = ''"
            ),
            {"role": SECURITY_ANALYST_ROLE},
        )
        connection.execute(
            text("UPDATE user SET role = :role WHERE role = :legacy_role"),
            {
                "role": SENIOR_ANALYST_ROLE,
                "legacy_role": LEGACY_ADMINISTRATOR_ROLE,
            },
        )
        connection.execute(
            text("UPDATE user SET role = :role WHERE role = :legacy_role"),
            {
                "role": SECURITY_ANALYST_ROLE,
                "legacy_role": LEGACY_VIEWER_ROLE,
            },
        )
        connection.execute(
            text(
                "UPDATE audit_log SET verdict = :new_verdict "
                "WHERE verdict = :legacy_verdict"
            ),
            {
                "new_verdict": "PHISHING / CREDENTIAL THEFT",
                "legacy_verdict": "CONFIRMED PHISHING",
            },
        )
        if not had_senior_review_status:
            connection.execute(
                text(
                    "UPDATE audit_log SET senior_review_status = :feedback_status "
                    "WHERE senior_feedback IS NOT NULL "
                    "AND TRIM(senior_feedback) != ''"
                ),
                {"feedback_status": SENIOR_REVIEW_FEEDBACK_REQUIRED},
            )
        connection.execute(
            text(
                "UPDATE audit_log SET senior_review_status = :pending_status "
                "WHERE senior_review_status IS NULL OR senior_review_status = ''"
            ),
            {"pending_status": SENIOR_REVIEW_PENDING},
        )


ARCHIVE_RETENTION_DAYS = 10


def _purge_expired_archives():
    cutoff = utc_now() - timedelta(days=ARCHIVE_RETENTION_DAYS)
    expired_entries = ArchivedAuditLog.query.filter(
        ArchivedAuditLog.archived_at < cutoff
    ).all()
    for entry in expired_entries:
        db.session.delete(entry)
    return len(expired_entries)


def _copy_audit_to_archive(entry):
    return ArchivedAuditLog(
        id=entry.id,
        url=entry.url,
        is_raw_ip=entry.is_raw_ip,
        has_typosquatting=entry.has_typosquatting,
        threat_api_score=entry.threat_api_score,
        verdict=entry.verdict,
        analyst_notes=entry.analyst_notes,
        timestamp=entry.timestamp,
        analyst_id=entry.analyst_id,
        evidence_json=entry.evidence_json,
        reviewer_id=entry.reviewer_id,
        reviewed_at=entry.reviewed_at,
        senior_feedback=entry.senior_feedback,
        feedback_by_id=entry.feedback_by_id,
        feedback_at=entry.feedback_at,
        false_positive_categories_json=entry.false_positive_categories_json,
        senior_review_status=entry.senior_review_status,
        decision_history_json=entry.decision_history_json,
    )


def _copy_archive_to_audit(entry):
    return AuditLog(
        id=entry.id,
        url=entry.url,
        is_raw_ip=entry.is_raw_ip,
        has_typosquatting=entry.has_typosquatting,
        threat_api_score=entry.threat_api_score,
        verdict=entry.verdict,
        analyst_notes=entry.analyst_notes,
        timestamp=entry.timestamp,
        analyst_id=entry.analyst_id,
        evidence_json=entry.evidence_json,
        reviewer_id=entry.reviewer_id,
        reviewed_at=entry.reviewed_at,
        senior_feedback=entry.senior_feedback,
        feedback_by_id=entry.feedback_by_id,
        feedback_at=entry.feedback_at,
        false_positive_categories_json=entry.false_positive_categories_json,
        senior_review_status=entry.senior_review_status,
        decision_history_json=entry.decision_history_json,
    )


def _archive_excess_verdicts():
    active_count = AuditLog.query.filter(
        AuditLog.verdict.in_(AUDIT_VERDICTS)
    ).count()
    excess_count = active_count - ACTIVE_VERDICT_LIMIT
    if excess_count <= 0:
        return 0

    oldest_entries = (
        AuditLog.query.filter(AuditLog.verdict.in_(AUDIT_VERDICTS))
        .order_by(
            func.coalesce(AuditLog.reviewed_at, AuditLog.timestamp),
            AuditLog.id,
        )
        .limit(excess_count)
        .all()
    )
    archived_ids = [entry.id for entry in oldest_entries]
    db.session.add_all([_copy_audit_to_archive(entry) for entry in oldest_entries])
    db.session.flush()
    # Notifications cannot keep links to verdicts removed from the active table.
    Notification.query.filter(
        Notification.audit_id.in_(archived_ids)
    ).delete(synchronize_session=False)
    db.session.flush()
    for entry in oldest_entries:
        db.session.delete(entry)
    db.session.flush()
    return len(oldest_entries)


def _load_json_list(value):
    items = json.loads(value or "[]")
    return [
        item
        for item in items
        if not isinstance(item, dict) or item.get("category") != "ip_address"
    ]


def _load_json_string_list(value):
    items = json.loads(value or "[]")
    return [item for item in items if isinstance(item, str)]


def _format_decision_timestamp(value):
    if not isinstance(value, str):
        logger.warning("Decision history contains a non-string timestamp: %r", value)
        return str(value)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        logger.warning("Decision history contains an invalid timestamp: %r", value)
        return value
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime("%b %d, %Y %H:%M UTC")


def _ordinal_label(value):
    if 10 <= value % 100 <= 13:
        suffix = "th"
    else:
        suffix = {1: "st", 2: "nd", 3: "rd"}.get(value % 10, "th")
    return f"{value}{suffix}"


def _prepare_audit_entry(entry):
    entry.evidence = _load_json_list(entry.evidence_json)
    entry.decision_history = _load_json_list(entry.decision_history_json)
    feedback_recheck_count = 0
    for decision in entry.decision_history:
        if isinstance(decision, dict):
            decision["display_timestamp"] = _format_decision_timestamp(
                decision.get("timestamp")
            )
            if decision.get("feedback_recheck") is True:
                feedback_recheck_count += 1
    entry.approval_round_label = _ordinal_label(feedback_recheck_count + 1)
    entry.false_positive_categories = _load_json_string_list(
        entry.false_positive_categories_json
    )
    entry.risk_assessment = assess_url_risk(
        entry.evidence, entry.false_positive_categories
    )


def _paginate_query(query, page, per_page):
    page = max(1, page)
    pagination = query.paginate(
        page=page, per_page=per_page, error_out=False
    )
    if pagination.pages and page > pagination.pages:
        pagination = query.paginate(
            page=pagination.pages, per_page=per_page, error_out=False
        )
    return pagination


def _reviewed_audit_query():
    return (
        AuditLog.query.join(User, AuditLog.reviewer_id == User.id)
        .filter(
            User.role == SECURITY_ANALYST_ROLE,
            AuditLog.verdict.in_(AUDIT_VERDICTS),
        )
    )


@app.route("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return render_template("landing.html")


@app.route("/login", methods=["GET", "POST"])
@csrf_protected
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = User.query.filter_by(username=username).first()

        if user is None or not check_password_hash(user.password, password):
            flash("Username or password is incorrect.", "error")
        elif user.is_suspended:
            flash(
                "This account is suspended. Contact an administrator.",
                "error",
            )
        else:
            login_user(user)
            session["csrf_token"] = secrets.token_urlsafe(32)
            flash("Welcome back.", "success")
            return redirect(url_for("dashboard"))

    return render_template("login.html", auth_back_url=url_for("index"))


@app.post("/logout")
@login_required
@csrf_protected
def logout():
    logout_user()
    session.clear()
    return redirect(url_for("index"))


def _submit_url_for_review():
    submitted_url = request.form.get("url", "").strip()
    try:
        analysis = analyze_submitted_url(
            submitted_url,
            threat_lookup=lookup_threat_intelligence,
            threat_lookup_requested=True,
        )
    except ValueError as exc:
        flash(str(exc), "error")
        return None

    evidence = analysis["evidence"]
    threat_status = analysis["threat_status"]
    entry = AuditLog(
        url=analysis["url"],
        has_typosquatting=analysis["has_typosquatting"],
        threat_api_score=100 if threat_status == "listed" else (
            0 if threat_status == "not_listed" else None
        ),
        verdict=UNREVIEWED_VERDICT,
        senior_review_status=SENIOR_REVIEW_PENDING,
        evidence_json=json.dumps(evidence),
        decision_history_json="[]",
        false_positive_categories_json="[]",
        timestamp=utc_now(),
        analyst_id=current_user.id,
    )
    db.session.add(entry)
    db.session.commit()
    flash("URL evidence saved. Review it and record an analyst verdict.", "success")
    return redirect(url_for("review", audit_id=entry.id))


@app.route("/analyze", methods=["GET", "POST"])
@login_required
@security_analyst_required
@csrf_protected
def analyze_url():
    if request.method == "POST":
        response = _submit_url_for_review()
        if response is not None:
            return response

    return render_template("analyze.html")


@app.route("/dashboard", methods=["GET", "POST"])
@login_required
@analyst_required
@csrf_protected
def dashboard():
    if request.method == "POST":
        if current_user.is_administrator:
            abort(403)
        response = _submit_url_for_review()
        if response is not None:
            return response

    pending_query = AuditLog.query.filter(
        or_(
            AuditLog.verdict == UNREVIEWED_VERDICT,
            AuditLog.senior_review_status == SENIOR_REVIEW_FEEDBACK_REQUIRED,
        )
    )
    recent_query = _reviewed_audit_query()
    reviewed_query = _reviewed_audit_query()
    if not current_user.is_administrator:
        pending_query = pending_query.filter(AuditLog.analyst_id == current_user.id)
        reviewed_query = reviewed_query.filter(
            or_(
                AuditLog.analyst_id == current_user.id,
                AuditLog.reviewer_id == current_user.id,
            )
        )
    pending_count = 0 if current_user.is_administrator else pending_query.count()
    recent_entries = []
    if current_user.is_administrator:
        recent_entries = (
            recent_query.order_by(
                AuditLog.timestamp.desc(), AuditLog.id.desc()
            )
            .limit(5)
            .all()
        )
        for entry in recent_entries:
            _prepare_audit_entry(entry)
    reviewed_history = []
    weekly_submissions = []
    weekly_submission_total = 0
    if current_user.is_security_analyst:
        reviewed_history = (
            AuditLog.query.filter(
                AuditLog.analyst_id == current_user.id,
                AuditLog.verdict.in_(AUDIT_VERDICTS),
            )
            .order_by(
                AuditLog.reviewed_at.desc(),
                AuditLog.timestamp.desc(),
                AuditLog.id.desc(),
            )
            .limit(5)
            .all()
        )
        for entry in reviewed_history:
            _prepare_audit_entry(entry)
        current_time = utc_now()
        current_week_start = (
            current_time - timedelta(days=current_time.weekday())
        ).replace(hour=0, minute=0, second=0, microsecond=0)
        first_week_start = current_week_start - timedelta(weeks=7)
        next_week_start = current_week_start + timedelta(weeks=1)
        weekly_counts = {
            first_week_start + timedelta(weeks=week_index): 0
            for week_index in range(8)
        }
        submission_times = (
            db.session.query(AuditLog.timestamp)
            .filter(
                AuditLog.analyst_id == current_user.id,
                AuditLog.timestamp >= first_week_start,
                AuditLog.timestamp < next_week_start,
            )
            .all()
        )
        for (submitted_at,) in submission_times:
            week_start = (
                submitted_at.replace(hour=0, minute=0, second=0, microsecond=0)
                - timedelta(days=submitted_at.weekday())
            )
            weekly_counts[week_start] += 1
        weekly_peak = max(weekly_counts.values(), default=0)
        weekly_submission_total = sum(weekly_counts.values())
        weekly_submissions = [
            {
                "label": week_start.strftime("%b %d"),
                "count": count,
                "percentage": round(count * 100 / weekly_peak) if weekly_peak else 0,
            }
            for week_start, count in weekly_counts.items()
            if count
        ]
    reviewed_count = reviewed_query.count()
    feedback_count = (
        AuditLog.query.filter(
            AuditLog.verdict.in_(AUDIT_VERDICTS),
            AuditLog.senior_review_status == SENIOR_REVIEW_FEEDBACK_REQUIRED,
        ).count()
        if current_user.is_administrator
        else 0
    )
    analyst_recheck_count = (
        AuditLog.query.filter(
            AuditLog.analyst_id == current_user.id,
            AuditLog.senior_review_status == SENIOR_REVIEW_FEEDBACK_REQUIRED,
        ).count()
        if current_user.is_security_analyst
        else 0
    )
    return render_template(
        "dashboard.html",
        pending_count=pending_count,
        reviewed_count=reviewed_count,
        feedback_count=feedback_count,
        analyst_recheck_count=analyst_recheck_count,
        recent_entries=recent_entries,
        reviewed_history=reviewed_history,
        weekly_submissions=weekly_submissions,
        weekly_submission_total=weekly_submission_total,
    )


@app.get("/queue")
@login_required
@security_analyst_required
def review_queue():
    entries_query = AuditLog.query.filter(
        AuditLog.analyst_id == current_user.id,
        or_(
            AuditLog.verdict == UNREVIEWED_VERDICT,
            AuditLog.senior_review_status == SENIOR_REVIEW_FEEDBACK_REQUIRED,
        ),
    )
    page_number = max(1, request.args.get("page", 1, type=int))
    entries = _paginate_query(
        entries_query.order_by(AuditLog.timestamp.desc(), AuditLog.id.desc()),
        page_number,
        20,
    )
    for entry in entries.items:
        _prepare_audit_entry(entry)
    return render_template(
        "queue.html",
        entries=entries,
        verdict_options=ANALYST_VERDICT_OPTIONS,
        risk_weights=RISK_WEIGHTS,
    )


@app.route("/review/<int:audit_id>", methods=["GET", "POST"])
@login_required
@analyst_required
@csrf_protected
def review(audit_id):
    entry = db.get_or_404(AuditLog, audit_id)
    needs_recheck = (
        entry.analyst_id == current_user.id
        and entry.senior_review_status == SENIOR_REVIEW_FEEDBACK_REQUIRED
    )
    can_review = (
        current_user.is_security_analyst
        and entry.analyst_id == current_user.id
        and (
            entry.verdict == UNREVIEWED_VERDICT
            or needs_recheck
        )
    )
    can_view = (
        (
            current_user.is_administrator
            and entry.verdict in AUDIT_VERDICTS
        )
        or (
            not current_user.is_administrator
            and (
                entry.analyst_id == current_user.id
                or entry.reviewer_id == current_user.id
            )
        )
    )
    if not can_view:
        abort(403)
    if request.method == "POST" and not can_review:
        abort(403)

    if request.method == "POST":
        verdict = request.form.get("verdict", "")
        analyst_notes = request.form.get("analyst_notes", "").strip()
        selected_false_positives = set(
            request.form.getlist("false_positive_categories")
        )
        evidence = _load_json_list(entry.evidence_json)
        flagged_categories = {
            item.get("category")
            for item in evidence
            if isinstance(item, dict)
            and item.get("state") == "flagged"
            and item.get("category") in RISK_WEIGHTS
        }
        if verdict not in ANALYST_VERDICT_OPTIONS:
            flash("Select a valid risk verdict.", "error")
        elif not analyst_notes:
            flash("Add investigation notes before recording the verdict.", "error")
        elif len(analyst_notes) > 5000:
            flash("Review notes must be 5,000 characters or fewer.", "error")
        elif not selected_false_positives.issubset(flagged_categories):
            flash("Only flagged URL or domain signals can be marked as possible false positives.", "error")
        else:
            history = _load_json_list(entry.decision_history_json)
            entry.false_positive_categories_json = json.dumps(
                sorted(selected_false_positives)
            )
            risk_assessment = assess_url_risk(
                evidence, selected_false_positives
            )
            history.append(
                {
                    "verdict": verdict,
                    "notes": analyst_notes,
                    "reviewer_id": current_user.id,
                    "reviewer": current_user.username,
                    "timestamp": utc_now().isoformat(timespec="seconds") + "Z",
                    "override": False,
                    "feedback_recheck": needs_recheck,
                    "false_positive_categories": sorted(
                        selected_false_positives
                    ),
                    "risk_score": risk_assessment["risk_score"],
                    "recommended_verdict": risk_assessment[
                        "recommended_verdict"
                    ],
                }
            )
            entry.verdict = verdict
            entry.analyst_notes = analyst_notes
            entry.reviewer_id = current_user.id
            entry.reviewed_at = utc_now()
            entry.senior_review_status = (
                SENIOR_REVIEW_RESUBMITTED if needs_recheck else SENIOR_REVIEW_PENDING
            )
            entry.decision_history_json = json.dumps(history)
            _notify_senior_team(
                "verdict_team",
                f"{current_user.username} "
                f"{'rechecked' if needs_recheck else 'submitted'} "
                f"{verdict} for record #{entry.id}.",
                audit_id=entry.id,
            )
            _archive_excess_verdicts()
            db.session.commit()
            flash(
                "Updated verdict sent for senior approval."
                if needs_recheck
                else "Analyst verdict saved to the audit history.",
                "success",
            )
            return redirect(url_for("dashboard"))

    _prepare_audit_entry(entry)
    return render_template(
        "review.html",
        entry=entry,
        can_review=can_review,
        needs_recheck=needs_recheck,
        verdict_options=ANALYST_VERDICT_OPTIONS,
        risk_weights=RISK_WEIGHTS,
    )


@app.get("/audit-log")
@login_required
@analyst_required
def audit_log():
    query_text = request.args.get("q", "").strip()[:200]
    requested_verdict_filter = request.args.get("verdict", "").strip()
    verdict_filter = next(
        (
            verdict
            for verdict in AUDIT_VERDICTS
            if verdict.casefold() == requested_verdict_filter.casefold()
        ),
        requested_verdict_filter,
    )
    open_record_id = request.args.get("open_record", type=int)
    page_number = request.args.get("page", 1, type=int)
    records_query = _filtered_audit_query(
        query_text, verdict_filter, _reviewed_audit_query()
    )
    if not current_user.is_administrator:
        records_query = records_query.filter(
            AuditLog.analyst_id == current_user.id
        )
    if open_record_id is not None:
        records_query = records_query.filter(AuditLog.id == open_record_id)
    records = _paginate_query(
        records_query.order_by(AuditLog.timestamp.desc(), AuditLog.id.desc()),
        page_number,
        50,
    )
    for entry in records.items:
        _prepare_audit_entry(entry)
    return render_template(
        "audit_log.html",
        records=records,
        query_text=query_text,
        verdict_filter=verdict_filter,
        verdict_options=AUDIT_VERDICTS,
        risk_weights=RISK_WEIGHTS,
        open_record_id=open_record_id,
        archive_retention_days=ARCHIVE_RETENTION_DAYS,
    )


@app.post("/audit-log/<int:audit_id>/archive")
@login_required
@analyst_required
@csrf_protected
def archive_audit_record(audit_id):
    entry = db.session.get(AuditLog, audit_id)
    if entry is None:
        abort(404)
    if not current_user.is_administrator and entry.analyst_id != current_user.id:
        abort(403)

    if db.session.get(ArchivedAuditLog, audit_id) is not None:
        flash("This audit record is already archived.", "error")
        return redirect(request.referrer or url_for("audit_log"))

    db.session.add(_copy_audit_to_archive(entry))
    db.session.flush()
    Notification.query.filter(Notification.audit_id == entry.id).delete(
        synchronize_session=False
    )
    db.session.delete(entry)
    db.session.commit()
    flash(f"Audit record #{audit_id} archived.", "success")
    return redirect(request.referrer or url_for("audit_log"))


@app.get("/audit-archive")
@login_required
@analyst_required
def audit_archive():
    _purge_expired_archives()
    archived_query = ArchivedAuditLog.query
    if not current_user.is_administrator:
        archived_query = archived_query.filter(
            ArchivedAuditLog.analyst_id == current_user.id
        )
    entries = archived_query.order_by(
        ArchivedAuditLog.archived_at.desc(),
        ArchivedAuditLog.id.desc(),
    ).all()
    cutoff = utc_now() - timedelta(days=ARCHIVE_RETENTION_DAYS)
    db.session.commit()
    return render_template(
        "archive.html",
        entries=entries,
        archive_retention_days=ARCHIVE_RETENTION_DAYS,
        restore_cutoff=cutoff,
    )


@app.post("/audit-archive/<int:archived_id>/restore")
@login_required
@analyst_required
@csrf_protected
def restore_audit_record(archived_id):
    entry = db.session.get(ArchivedAuditLog, archived_id)
    if entry is None:
        abort(404)
    if not current_user.is_administrator and entry.analyst_id != current_user.id:
        abort(403)

    cutoff = utc_now() - timedelta(days=ARCHIVE_RETENTION_DAYS)
    if entry.archived_at < cutoff:
        db.session.delete(entry)
        db.session.commit()
        flash("This archive has expired and can no longer be restored.", "error")
        return redirect(url_for("audit_archive"))

    if db.session.get(AuditLog, archived_id) is not None:
        flash("This record is already in audit history.", "error")
        return redirect(url_for("audit_archive"))

    db.session.add(_copy_archive_to_audit(entry))
    db.session.delete(entry)
    db.session.commit()
    flash(f"Audit record #{archived_id} restored.", "success")
    return redirect(url_for("audit_log"))


@app.get("/audit-log/download.pdf")
@login_required
@analyst_required
def download_audit_history_pdf():
    scope = request.args.get("scope", "filtered").strip().lower()
    record_id = request.args.get("record_id", type=int)

    records_query = _reviewed_audit_query()
    if not current_user.is_administrator:
        records_query = records_query.filter(
            AuditLog.analyst_id == current_user.id
        )

    if scope == "record" and record_id is not None:
        records_query = records_query.filter(AuditLog.id == record_id)
        entries = records_query.order_by(
            AuditLog.timestamp.desc(), AuditLog.id.desc()
        ).all()
        filename = f"webguard-audit-history-record-{record_id}.pdf"
    elif scope == "all":
        entries = records_query.order_by(
            AuditLog.timestamp.desc(), AuditLog.id.desc()
        ).all()
        filename = "webguard-audit-history-all.pdf"
    else:
        scope = "filtered"
        query_text = request.args.get("q", "").strip()[:200]
        requested_verdict_filter = request.args.get("verdict", "").strip()
        verdict_filter = next(
            (
                verdict
                for verdict in AUDIT_VERDICTS
                if verdict.casefold() == requested_verdict_filter.casefold()
            ),
            requested_verdict_filter,
        )
        records_query = _filtered_audit_query(
            query_text, verdict_filter, records_query
        )
        entries = records_query.order_by(
            AuditLog.timestamp.desc(), AuditLog.id.desc()
        ).all()
        filename = "webguard-audit-history-filtered.pdf"

    if scope == "record" and not entries:
        abort(404)

    output = BytesIO()
    page_width, page_height = letter
    pdf = pdf_canvas.Canvas(output, pagesize=letter, pageCompression=0)
    pdf.setTitle("WebGuard Audit History")
    pdf.setAuthor("WebGuard")

    def draw_header():
        pdf.setFillColor(colors.HexColor("#0c1a2c"))
        pdf.rect(0, page_height - 82, page_width, 82, fill=1, stroke=0)
        pdf.setFillColor(colors.white)
        pdf.setFont("Helvetica-Bold", 18)
        pdf.drawString(44, page_height - 38, "WebGuard Audit History")
        pdf.setFillColor(colors.HexColor("#d1dce9"))
        pdf.setFont("Helvetica", 8)
        pdf.drawString(
            44,
            page_height - 58,
            f"{scope.title()} export  |  Generated {utc_now().strftime('%Y-%m-%d %H:%M UTC')}  |  {len(entries)} record(s)",
        )

    def draw_wrapped(label, value, y, font_size=9):
        pdf.setFillColor(colors.HexColor("#64748b"))
        pdf.setFont("Helvetica-Bold", font_size)
        pdf.drawString(44, y, label)
        label_width = pdf.stringWidth(label, "Helvetica-Bold", font_size)
        available_width = page_width - 44 - 44 - label_width - 8
        text = "" if value is None else str(value)
        lines = simpleSplit(text, "Helvetica", font_size, available_width)
        if not lines:
            lines = [""]
        pdf.setFillColor(colors.HexColor("#10243a"))
        pdf.setFont("Helvetica", font_size)
        for index, line in enumerate(lines):
            pdf.drawString(
                44 + label_width + 8,
                y - index * (font_size + 3),
                line,
            )
        return y - len(lines) * (font_size + 3)

    draw_header()
    y = page_height - 112

    if not entries:
        pdf.setFillColor(colors.HexColor("#64748b"))
        pdf.setFont("Helvetica", 10)
        pdf.drawString(44, y, "No audit records matched this export.")
    else:
        for entry in entries:
            if y < 130:
                pdf.showPage()
                draw_header()
                y = page_height - 112

            evidence = _load_json_list(entry.evidence_json)
            decision_history = _load_json_list(entry.decision_history_json)
            reviewed_at = (
                entry.reviewed_at.strftime("%Y-%m-%d %H:%M:%S UTC")
                if entry.reviewed_at
                else "Not reviewed"
            )

            pdf.setFillColor(colors.HexColor("#10243a"))
            pdf.setFont("Helvetica-Bold", 12)
            pdf.drawString(44, y, f"Record #{entry.id}")
            y -= 19
            y = draw_wrapped("Submitted URL:", entry.url, y)
            y = draw_wrapped("Verdict:", entry.verdict, y)
            y = draw_wrapped(
                "Analyst:",
                entry.analyst.username if entry.analyst else "Unknown analyst",
                y,
            )
            y = draw_wrapped(
                "Submitted:",
                entry.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"),
                y,
            )
            y = draw_wrapped("Reviewed:", reviewed_at, y)
            y = draw_wrapped("Senior review:", entry.senior_review_status, y)
            y = draw_wrapped("Analyst notes:", entry.analyst_notes or "None", y)
            y = draw_wrapped("Senior feedback:", entry.senior_feedback or "None", y)

            signal_lines = []
            for item in evidence:
                if isinstance(item, dict):
                    title = item.get("title", "Evidence")
                    detail = item.get("detail", "")
                    state = item.get("state", "")
                    signal_lines.append(f"{title}: {detail} ({state})")
            y = draw_wrapped(
                "Evidence:",
                "; ".join(signal_lines) if signal_lines else "No evidence details",
                y,
            )

            if decision_history:
                y = draw_wrapped(
                    "Decision history:",
                    " | ".join(
                        str(item) for item in decision_history
                        if isinstance(item, dict)
                    )
                    if any(isinstance(item, dict) for item in decision_history)
                    else "No decision details",
                    y,
                )

            pdf.setStrokeColor(colors.HexColor("#d9e2ec"))
            pdf.line(44, y - 8, page_width - 44, y - 8)
            y -= 26

    pdf.save()
    response = Response(output.getvalue(), content_type="application/pdf")
    response.headers["Content-Disposition"] = (
        f'attachment; filename="{filename}"'
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.post("/audit-log/<int:audit_id>/feedback")
@login_required
@admin_required
@csrf_protected
def save_verdict_feedback(audit_id):
    entry = db.get_or_404(AuditLog, audit_id)
    if entry.verdict == UNREVIEWED_VERDICT:
        abort(400, description="Feedback can only be recorded for a reviewed verdict.")

    feedback = request.form.get("senior_feedback", "").strip()
    if not feedback:
        flash("Enter feedback before saving.", "error")
    elif len(feedback) > 5000:
        flash("Feedback must be 5,000 characters or fewer.", "error")
    else:
        entry.senior_feedback = feedback
        entry.feedback_by_id = current_user.id
        entry.feedback_at = utc_now()
        entry.senior_review_status = SENIOR_REVIEW_FEEDBACK_REQUIRED
        analyst = db.session.get(User, entry.analyst_id) if entry.analyst_id else None
        _create_notification(
            analyst,
            "verdict_feedback",
            f"Senior feedback is waiting on record #{entry.id}.",
            audit_id=entry.id,
        )
        _notify_senior_team(
            "verdict_team",
            f"{current_user.username} requested a recheck for record #{entry.id}.",
            audit_id=entry.id,
        )
        db.session.commit()
        flash("Marked FOR CHECKING for analyst recheck.", "success")

    return redirect(url_for("audit_log"))


@app.post("/audit-log/<int:audit_id>/approve")
@login_required
@admin_required
@csrf_protected
def approve_verdict(audit_id):
    entry = db.get_or_404(AuditLog, audit_id)
    if entry.verdict == UNREVIEWED_VERDICT:
        abort(400, description="Only reviewed verdicts can be approved.")
    if entry.senior_review_status == SENIOR_REVIEW_FEEDBACK_REQUIRED:
        abort(409, description="The analyst must recheck the requested feedback first.")

    entry.senior_review_status = SENIOR_REVIEW_APPROVED
    analyst = db.session.get(User, entry.analyst_id) if entry.analyst_id else None
    _create_notification(
        analyst,
        "verdict_approved",
        f"Your verdict for record #{entry.id} was approved.",
        audit_id=entry.id,
    )
    _notify_senior_team(
        "verdict_team",
        f"{current_user.username} approved the verdict for record #{entry.id}.",
        audit_id=entry.id,
    )
    db.session.commit()
    flash("Verdict approved. The analyst's decision was not changed.", "success")
    return redirect(url_for("audit_log"))


def _reports_summary():
    now = utc_now()
    report_end = now.date()
    report_start = report_end - timedelta(days=6)
    weekly_cutoff = datetime.combine(report_start, datetime.min.time())
    weekly_end = datetime.combine(report_end + timedelta(days=1), datetime.min.time())
    daily_counts = dict(
        _reviewed_audit_query().with_entities(
            func.date(AuditLog.reviewed_at), func.count(AuditLog.id)
        )
        .filter(
            AuditLog.reviewed_at >= weekly_cutoff,
            AuditLog.reviewed_at < weekly_end,
        )
        .group_by(func.date(AuditLog.reviewed_at))
        .all()
    )
    weekly_total_count = sum(daily_counts.values())
    daily_max = max(daily_counts.values(), default=0)
    weekly_activity = []
    for day_offset in range(7):
        day = report_start + timedelta(days=day_offset)
        count = daily_counts.get(day.isoformat(), 0)
        weekly_activity.append(
            {
                "weekday": day.strftime("%a"),
                "date": day.strftime("%b %d"),
                "count": count,
                "bar_height": round(count * 100 / daily_max) if daily_max else 0,
            }
        )
    peak_day = max(weekly_activity, key=lambda day: day["count"])
    if not weekly_total_count:
        peak_day = None

    total_reviewed = _reviewed_audit_query().count()
    feedback_count = _reviewed_audit_query().filter(
        AuditLog.senior_review_status == SENIOR_REVIEW_FEEDBACK_REQUIRED,
    ).count()
    approved_count = _reviewed_audit_query().filter(
        AuditLog.senior_review_status == SENIOR_REVIEW_APPROVED,
    ).count()
    awaiting_approval_count = _reviewed_audit_query().filter(
        or_(
            AuditLog.senior_review_status == SENIOR_REVIEW_PENDING,
            AuditLog.senior_review_status == SENIOR_REVIEW_RESUBMITTED,
        ),
    ).count()
    approval_rate = round(approved_count * 100 / total_reviewed) if total_reviewed else 0
    senior_review_coverage = (
        round((approved_count + feedback_count) * 100 / total_reviewed)
        if total_reviewed
        else 0
    )
    return {
        "total_reviewed": total_reviewed,
        "weekly_total_count": weekly_total_count,
        "weekly_activity": weekly_activity,
        "weekly_average": round(weekly_total_count / 7, 1),
        "peak_day": peak_day,
        "report_start_label": report_start.strftime("%b %d, %Y"),
        "report_end_label": report_end.strftime("%b %d, %Y"),
        "generated_at_label": now.strftime("%b %d, %Y %H:%M UTC"),
        "feedback_count": feedback_count,
        "approved_count": approved_count,
        "awaiting_approval_count": awaiting_approval_count,
        "approval_rate": approval_rate,
        "senior_review_coverage": senior_review_coverage,
        "action_required_count": feedback_count + awaiting_approval_count,
    }


@app.get("/reports")
@login_required
@admin_required
def reports():
    return render_template(
        "reports.html",
        **_reports_summary(),
        reviewed_entries=_reviewed_audit_query()
        .order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
        .all(),
    )


@app.get("/reports/download.pdf")
@login_required
@admin_required
def download_report_pdf():
    summary = _reports_summary()
    output = BytesIO()
    page_width, page_height = letter
    pdf = pdf_canvas.Canvas(output, pagesize=letter, pageCompression=0)
    pdf.setTitle("WebGuard Senior Analyst Executive Report")
    pdf.setAuthor("WebGuard")

    pdf.setFillColor(colors.HexColor("#0c1a2c"))
    pdf.rect(0, page_height - 132, page_width, 132, fill=1, stroke=0)
    pdf.setFillColor(colors.HexColor("#8fc2ff"))
    pdf.setFont("Helvetica-Bold", 9)
    pdf.drawString(44, page_height - 38, "WEBGUARD  /  MANAGEMENT SUMMARY")
    pdf.setFillColor(colors.white)
    pdf.setFont("Helvetica-Bold", 21)
    pdf.drawString(44, page_height - 68, "Senior Analyst Executive Report")
    pdf.setFillColor(colors.HexColor("#d1dce9"))
    pdf.setFont("Helvetica", 10)
    pdf.drawString(
        44,
        page_height - 89,
        f"Reporting period: {summary['report_start_label']} - {summary['report_end_label']}",
    )
    pdf.setFont("Helvetica", 8)
    pdf.drawString(44, page_height - 108, f"Generated {summary['generated_at_label']}")

    cards = (
        ("ALL-TIME VERDICTS", str(summary["total_reviewed"]), "final decisions"),
        ("LAST 7 DAYS", str(summary["weekly_total_count"]), "reviews completed"),
        ("APPROVAL RATE", f"{summary['approval_rate']}%", "of all verdicts"),
        ("ACTION REQUIRED", str(summary["action_required_count"]), "feedback + pending"),
    )
    card_y = page_height - 222
    card_width = (page_width - 88 - 30) / 4
    for index, (label, value, note) in enumerate(cards):
        card_x = 44 + index * (card_width + 10)
        pdf.setFillColor(colors.HexColor("#f1f5fa"))
        pdf.setStrokeColor(colors.HexColor("#d9e2ec"))
        pdf.roundRect(card_x, card_y, card_width, 72, 8, fill=1, stroke=1)
        pdf.setFillColor(colors.HexColor("#5b6b7e"))
        pdf.setFont("Helvetica-Bold", 7)
        pdf.drawString(card_x + 10, card_y + 53, label)
        pdf.setFillColor(colors.HexColor("#10243a"))
        pdf.setFont("Helvetica-Bold", 21)
        pdf.drawString(card_x + 10, card_y + 27, value)
        pdf.setFillColor(colors.HexColor("#64748b"))
        pdf.setFont("Helvetica", 7)
        pdf.drawString(card_x + 10, card_y + 11, note)

    pdf.setFillColor(colors.HexColor("#10243a"))
    pdf.setFont("Helvetica-Bold", 13)
    pdf.drawString(44, page_height - 250, "Executive brief")
    peak_day = summary["peak_day"]
    if peak_day:
        brief = (
            f"{summary['weekly_total_count']} verdicts were reviewed during the "
            f"7-day period, averaging {summary['weekly_average']} per day. "
            f"Peak activity was {peak_day['weekday']}, with {peak_day['count']} reviews. "
            f"Senior review coverage across all verdicts is "
            f"{summary['senior_review_coverage']}%."
        )
    else:
        brief = (
            "No verdicts were reviewed during the 7-day reporting period. "
            f"Senior review coverage across all verdicts is "
            f"{summary['senior_review_coverage']}%."
        )
    pdf.setFillColor(colors.HexColor("#425466"))
    pdf.setFont("Helvetica", 9)
    for index, line in enumerate(
        simpleSplit(brief, "Helvetica", 9, page_width - 88)
    ):
        pdf.drawString(44, page_height - 270 - (index * 13), line)

    chart_title_y = page_height - 330
    pdf.setFillColor(colors.HexColor("#10243a"))
    pdf.setFont("Helvetica-Bold", 13)
    pdf.drawString(44, chart_title_y, "Daily review activity")
    pdf.setFillColor(colors.HexColor("#64748b"))
    pdf.setFont("Helvetica", 8)
    pdf.drawRightString(
        page_width - 44,
        chart_title_y,
        f"{summary['report_start_label']} - {summary['report_end_label']}",
    )

    chart_x = 76
    chart_width = page_width - 120
    chart_bottom = 270
    chart_height = 142
    scale_max = max((day["count"] for day in summary["weekly_activity"]), default=0) or 1
    for fraction in (0, 0.5, 1):
        grid_y = chart_bottom + chart_height * fraction
        grid_value = round(scale_max * fraction)
        pdf.setStrokeColor(colors.HexColor("#e2e8f0"))
        pdf.setLineWidth(0.6)
        pdf.line(chart_x, grid_y, chart_x + chart_width, grid_y)
        pdf.setFillColor(colors.HexColor("#64748b"))
        pdf.setFont("Helvetica", 7)
        pdf.drawRightString(chart_x - 8, grid_y - 2, str(grid_value))

    slot_width = chart_width / len(summary["weekly_activity"])
    bar_width = 28
    for index, day in enumerate(summary["weekly_activity"]):
        bar_x = chart_x + index * slot_width + (slot_width - bar_width) / 2
        bar_height = chart_height * day["count"] / scale_max
        if bar_height:
            pdf.setFillColor(colors.HexColor("#2878ce"))
            pdf.roundRect(
                bar_x,
                chart_bottom,
                bar_width,
                bar_height,
                4,
                fill=1,
                stroke=0,
            )
        pdf.setFillColor(colors.HexColor("#10243a"))
        pdf.setFont("Helvetica-Bold", 8)
        pdf.drawCentredString(
            bar_x + bar_width / 2,
            chart_bottom + bar_height + 7,
            str(day["count"]),
        )
        pdf.setFont("Helvetica-Bold", 8)
        pdf.drawCentredString(
            bar_x + bar_width / 2,
            chart_bottom - 17,
            day["weekday"],
        )
        pdf.setFillColor(colors.HexColor("#64748b"))
        pdf.setFont("Helvetica", 7)
        pdf.drawCentredString(
            bar_x + bar_width / 2,
            chart_bottom - 29,
            day["date"],
        )

    workflow_y = 190
    pdf.setStrokeColor(colors.HexColor("#d9e2ec"))
    pdf.line(44, workflow_y + 18, page_width - 44, workflow_y + 18)
    pdf.setFillColor(colors.HexColor("#10243a"))
    pdf.setFont("Helvetica-Bold", 11)
    pdf.drawString(44, workflow_y, "Senior review workflow (all-time)")
    workflow_items = (
        ("Approved", summary["approved_count"]),
        ("Feedback / recheck", summary["feedback_count"]),
        ("Awaiting approval", summary["awaiting_approval_count"]),
        ("Review coverage", f"{summary['senior_review_coverage']}%"),
    )
    for index, (label, value) in enumerate(workflow_items):
        item_x = 44 + index * ((page_width - 88) / 4)
        pdf.setFillColor(colors.HexColor("#64748b"))
        pdf.setFont("Helvetica", 8)
        pdf.drawString(item_x, workflow_y - 22, label)
        pdf.setFillColor(colors.HexColor("#10243a"))
        pdf.setFont("Helvetica-Bold", 14)
        pdf.drawString(item_x, workflow_y - 42, str(value))

    pdf.setStrokeColor(colors.HexColor("#d9e2ec"))
    pdf.line(44, 94, page_width - 44, 94)
    pdf.setFillColor(colors.HexColor("#64748b"))
    pdf.setFont("Helvetica", 7)
    pdf.drawString(
        44,
        78,
        "Prepared from WebGuard analyst review records. All timestamps are UTC.",
    )
    pdf.save()

    response = Response(output.getvalue(), content_type="application/pdf")
    response.headers["Content-Disposition"] = (
        'attachment; filename="webguard-executive-report.pdf"'
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    return response


def _csv_safe_cell(value):
    text_value = "" if value is None else str(value)
    if text_value.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")):
        return "'" + text_value
    return text_value


@app.get("/reports/download.csv")
@login_required
@admin_required
def download_report():
    output = StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(
        (
            "Submitted URL",
            "Verdict",
            "Analyst",
            "Submitted (UTC)",
            "Reviewed (UTC)",
            "Senior review",
            "Analyst notes",
            "Senior feedback",
            "Domain and URL signals",
        )
    )
    entries = _reviewed_audit_query().order_by(
        AuditLog.timestamp.desc(), AuditLog.id.desc()
    ).all()
    for entry in entries:
        evidence = _load_json_list(entry.evidence_json)
        signal_summary = " | ".join(
            f"{item['title']}: {item['detail']}"
            for item in evidence
            if isinstance(item, dict) and "title" in item and "detail" in item
        )
        reviewed_at = (
            entry.reviewed_at.strftime("%Y-%m-%d %H:%M:%S UTC")
            if entry.reviewed_at
            else ""
        )
        writer.writerow(
            _csv_safe_cell(value)
            for value in (
                entry.url,
                entry.verdict,
                entry.analyst.username if entry.analyst else "Unknown analyst",
                entry.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"),
                reviewed_at,
                entry.senior_review_status,
                entry.analyst_notes,
                entry.senior_feedback,
                signal_summary,
            )
        )

    response = Response(output.getvalue(), content_type="text/csv; charset=utf-8")
    response.headers["Content-Disposition"] = (
        'attachment; filename="webguard-verdict-report.csv"'
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def _filtered_audit_query(query_text, verdict_filter, records_query=None):
    if records_query is None:
        records_query = AuditLog.query
    if query_text:
        records_query = records_query.filter(
            or_(
                AuditLog.url.ilike(f"%{query_text}%"),
                AuditLog.analyst_notes.ilike(f"%{query_text}%"),
                AuditLog.senior_feedback.ilike(f"%{query_text}%"),
            )
        )
    if verdict_filter == UNREVIEWED_VERDICT or verdict_filter in AUDIT_VERDICTS:
        records_query = records_query.filter(AuditLog.verdict == verdict_filter)
    return records_query


@app.post("/notifications/read")
@login_required
@csrf_protected
def mark_notifications_read():
    Notification.query.filter_by(
        recipient_id=current_user.id, read_at=None
    ).update(
        {Notification.read_at: utc_now()},
        synchronize_session=False,
    )
    db.session.commit()

    next_path = request.form.get("next", "")
    if (
        not next_path.startswith("/")
        or next_path.startswith("//")
        or "\\" in next_path
    ):
        next_path = url_for("dashboard")
    return redirect(next_path)


@app.post("/notifications/<int:notification_id>/open")
@login_required
@csrf_protected
def open_notification(notification_id):
    notification = _notifications_for_user(current_user).filter(
        Notification.id == notification_id
    ).first_or_404()
    if notification.read_at is None:
        notification.read_at = utc_now()
        db.session.commit()

    if notification.audit_id is not None:
        return redirect(url_for("audit_log", open_record=notification.audit_id))
    if current_user.is_administrator:
        return redirect(url_for("admin"))
    return redirect(url_for("dashboard"))


@app.route("/admin", methods=["GET", "POST"])
@login_required
@admin_required
@csrf_protected
def admin():
    if request.method == "POST":
        allowed_roles = {SECURITY_ANALYST_ROLE, SENIOR_ANALYST_ROLE}

        action = request.form.get("action")
        if action == "create_user":
            username = request.form.get("new_username", "").strip()
            password = request.form.get("new_password", "")
            requested_role = request.form.get("new_role", "")
            if len(username) < 3 or len(username) > 40:
                flash("Username must be between 3 and 40 characters.", "error")
            elif not password_meets_policy(password):
                flash(
                    "Password must be at least 12 characters and include an "
                    "uppercase letter, a lowercase letter, a number, and a "
                    "special character.",
                    "error",
                )
            elif requested_role not in allowed_roles:
                flash("Select a valid account role.", "error")
            elif User.query.filter_by(username=username).first():
                flash("That username is already in use.", "error")
            else:
                new_user = User(
                    username=username,
                    password=generate_password_hash(password),
                    role=requested_role,
                )
                db.session.add(new_user)
                db.session.flush()
                _notify_senior_team(
                    "account_team",
                    f"{current_user.username} created an account for {username}.",
                    excluded_user_ids={current_user.id, new_user.id},
                )
                _create_notification(
                    new_user,
                    "account_personal",
                    "Your WebGuard account has been created.",
                )
                db.session.commit()
                flash(
                    f"Created {_display_role_name(requested_role)} account for {username}. "
                    "Share the login credentials securely.",
                    "success",
                )
                return redirect(url_for("admin"))
        elif action == "toggle_suspension":
            user_id = request.form.get("user_id", type=int)
            user = db.session.get(User, user_id) if user_id else None
            if user is None:
                flash("Select a valid user account.", "error")
            elif user.id == current_user.id:
                flash("You cannot suspend your own account.", "error")
            else:
                user.is_suspended = not user.is_suspended
                status = "Reactivated" if not user.is_suspended else "Suspended"
                _notify_senior_team(
                    "account_team",
                    f"{current_user.username} {status.lower()} "
                    f"{user.username}'s account.",
                    excluded_user_ids={current_user.id, user.id},
                )
                if not user.is_suspended:
                    _create_notification(
                        user,
                        "account_personal",
                        "Your WebGuard account has been reactivated.",
                    )
                db.session.commit()
                flash(f"{status} {user.username}'s account.", "success")
                return redirect(url_for("admin"))
        else:
            user_id = request.form.get("user_id", type=int)
            requested_role = request.form.get("role", "")
            user = db.session.get(User, user_id) if user_id else None
            if user is None or requested_role not in allowed_roles:
                flash("Select a valid user and role.", "error")
            elif (
                user.id == current_user.id
                and requested_role != SENIOR_ANALYST_ROLE
            ):
                flash("You cannot remove your own administrator access.", "error")
            elif (
                user.role == SENIOR_ANALYST_ROLE
                and requested_role != SENIOR_ANALYST_ROLE
                and User.query.filter_by(role=SENIOR_ANALYST_ROLE).count() <= 1
            ):
                flash("At least one administrator account must remain.", "error")
            else:
                previous_role = user.role
                user.role = requested_role
                if previous_role != requested_role:
                    _notify_senior_team(
                        "account_team",
                        f"{current_user.username} changed {user.username}'s role "
                        f"to {_display_role_name(requested_role)}.",
                        excluded_user_ids={current_user.id, user.id},
                    )
                    _create_notification(
                        user,
                        "account_personal",
                        "Your WebGuard role changed to "
                        f"{_display_role_name(requested_role)}.",
                    )
                db.session.commit()
                flash(f"Updated {user.username}'s role.", "success")
                return redirect(url_for("admin"))

    user_page = max(1, request.args.get("page", 1, type=int))
    users_pagination = _paginate_query(
        User.query.order_by(User.username.asc()),
        user_page,
        20,
    )
    return render_template(
        "admin.html",
        users=users_pagination.items,
        users_pagination=users_pagination,
        user_count=users_pagination.total,
        administrator_count=User.query.filter_by(
            role=SENIOR_ANALYST_ROLE
        ).count(),
        analyst_count=User.query.filter_by(
            role=SECURITY_ANALYST_ROLE
        ).count(),
        role_options=(SECURITY_ANALYST_ROLE, SENIOR_ANALYST_ROLE),
        urlhaus_configured=bool(os.environ.get("URLHAUS_AUTH_KEY")),
        virustotal_configured=bool(os.environ.get("VIRUSTOTAL_API_KEY")),
    )


@app.cli.command("create-admin")
def create_admin():
    username = click.prompt("Senior Security Analyst / Administrator username").strip()
    if len(username) < 3 or len(username) > 40:
        raise click.ClickException("Username must be between 3 and 40 characters.")
    if User.query.filter_by(username=username).first():
        raise click.ClickException("That username already exists.")
    password = click.prompt(
        "Senior Security Analyst / Administrator password",
        hide_input=True,
        confirmation_prompt=True,
    )
    if not password_meets_policy(password):
        raise click.ClickException(
            "Password must be at least 12 characters and include an uppercase "
            "letter, a lowercase letter, a number, and a special character."
        )
    db.session.add(
        User(
            username=username,
            password=generate_password_hash(password),
            role=SENIOR_ANALYST_ROLE,
        )
    )
    db.session.commit()
    click.echo(f"Created senior analyst / administrator account: {username}")


with app.app_context():
    db.create_all()
    migrate_database()
    _archive_excess_verdicts()
    _purge_expired_archives()
    db.session.commit()


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
