from datetime import datetime, timezone

from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy


db = SQLAlchemy()

UNREVIEWED_VERDICT = "UNREVIEWED"
SENIOR_REVIEW_PENDING = "PENDING"
SENIOR_REVIEW_APPROVED = "APPROVED"
SENIOR_REVIEW_FEEDBACK_REQUIRED = "FEEDBACK_REQUIRED"
SENIOR_REVIEW_RESUBMITTED = "RESUBMITTED"
AUDIT_VERDICTS = (
    "SAFE",
    "SUSPICIOUS",
    "PHISHING / CREDENTIAL THEFT",
    "SCAM / FRAUD",
    "MALWARE / MALICIOUS DOWNLOAD",
    "IMPERSONATION / SPOOFING",
    "MALICIOUS REDIRECT",
    "COMPROMISED WEBSITE",
    "EMAIL / LINK SCAM",
)
ANALYST_VERDICT_OPTIONS = ("SAFE", "SUSPICIOUS")
SECURITY_ANALYST_ROLE = "Security Analyst"
SENIOR_ANALYST_ROLE = "Senior Security Analyst / Administrator"
LEGACY_ADMINISTRATOR_ROLE = "Administrator"
LEGACY_VIEWER_ROLE = "Viewer/User"


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False, index=True)
    password = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(64), nullable=False, default=SECURITY_ANALYST_ROLE)
    is_suspended = db.Column(db.Boolean, nullable=False, default=False)
    submissions = db.relationship(
        "AuditLog",
        foreign_keys="AuditLog.analyst_id",
        back_populates="analyst",
        lazy=True,
    )
    reviews = db.relationship(
        "AuditLog",
        foreign_keys="AuditLog.reviewer_id",
        back_populates="reviewer",
        lazy=True,
    )
    feedback_submissions = db.relationship(
        "AuditLog",
        foreign_keys="AuditLog.feedback_by_id",
        back_populates="feedback_author",
        lazy=True,
    )

    @property
    def is_administrator(self):
        return self.role == SENIOR_ANALYST_ROLE

    @property
    def is_security_analyst(self):
        return self.role == SECURITY_ANALYST_ROLE

    @property
    def can_access_analyst_tools(self):
        return self.is_administrator or self.is_security_analyst


class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    url = db.Column(db.Text, nullable=False)
    is_raw_ip = db.Column(db.Boolean, nullable=False, default=False)
    has_typosquatting = db.Column(db.Boolean, nullable=False, default=False)
    threat_api_score = db.Column(db.Integer, nullable=True)
    verdict = db.Column(
        db.String(30), nullable=False, default=UNREVIEWED_VERDICT, index=True
    )
    analyst_notes = db.Column(db.Text, nullable=True)
    timestamp = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    analyst_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    evidence_json = db.Column(db.Text, nullable=False, default="[]")
    reviewer_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    reviewed_at = db.Column(db.DateTime, nullable=True)
    senior_feedback = db.Column(db.Text, nullable=True)
    feedback_by_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    feedback_at = db.Column(db.DateTime, nullable=True)
    false_positive_categories_json = db.Column(
        db.Text, nullable=False, default="[]"
    )
    senior_review_status = db.Column(
        db.String(30), nullable=False, default=SENIOR_REVIEW_PENDING
    )
    decision_history_json = db.Column(db.Text, nullable=False, default="[]")
    analyst = db.relationship(
        "User", foreign_keys=[analyst_id], back_populates="submissions"
    )
    reviewer = db.relationship(
        "User", foreign_keys=[reviewer_id], back_populates="reviews"
    )
    feedback_author = db.relationship(
        "User", foreign_keys=[feedback_by_id], back_populates="feedback_submissions"
    )


class ArchivedAuditLog(db.Model):
    __tablename__ = "archived_audit_log"

    id = db.Column(db.Integer, primary_key=True)
    url = db.Column(db.Text, nullable=False)
    is_raw_ip = db.Column(db.Boolean, nullable=False, default=False)
    has_typosquatting = db.Column(db.Boolean, nullable=False, default=False)
    threat_api_score = db.Column(db.Integer, nullable=True)
    verdict = db.Column(db.String(30), nullable=False)
    analyst_notes = db.Column(db.Text, nullable=True)
    timestamp = db.Column(db.DateTime, nullable=False)
    analyst_id = db.Column(db.Integer, nullable=True)
    evidence_json = db.Column(db.Text, nullable=False, default="[]")
    reviewer_id = db.Column(db.Integer, nullable=True)
    reviewed_at = db.Column(db.DateTime, nullable=True)
    senior_feedback = db.Column(db.Text, nullable=True)
    feedback_by_id = db.Column(db.Integer, nullable=True)
    feedback_at = db.Column(db.DateTime, nullable=True)
    false_positive_categories_json = db.Column(
        db.Text, nullable=False, default="[]"
    )
    senior_review_status = db.Column(db.String(30), nullable=False)
    decision_history_json = db.Column(db.Text, nullable=False, default="[]")
    archived_at = db.Column(
        db.DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc).replace(tzinfo=None),
    )


class Notification(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    recipient_id = db.Column(
        db.Integer, db.ForeignKey("user.id"), nullable=False, index=True
    )
    event_type = db.Column(db.String(40), nullable=False)
    message = db.Column(db.String(255), nullable=False)
    audit_id = db.Column(db.Integer, db.ForeignKey("audit_log.id"), nullable=True)
    created_at = db.Column(
        db.DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc).replace(tzinfo=None),
    )
    read_at = db.Column(db.DateTime, nullable=True)
