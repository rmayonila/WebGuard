import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

database_url = os.environ.get("WEBGUARD_DATABASE_URL")
os.environ["WEBGUARD_DATABASE_URL"] = "sqlite://"

import app as app_module
from app import app, migrate_database, _archive_excess_verdicts, _copy_audit_to_archive, utc_now
from models import (
    ANALYST_VERDICT_OPTIONS,
    AUDIT_VERDICTS,
    ArchivedAuditLog,
    LEGACY_ADMINISTRATOR_ROLE,
    LEGACY_VIEWER_ROLE,
    SECURITY_ANALYST_ROLE,
    SENIOR_ANALYST_ROLE,
    SENIOR_REVIEW_RESUBMITTED,
    UNREVIEWED_VERDICT,
    AuditLog,
    Notification,
    User,
    db,
)
from werkzeug.security import generate_password_hash

if database_url is None:
    os.environ.pop("WEBGUARD_DATABASE_URL", None)
else:
    os.environ["WEBGUARD_DATABASE_URL"] = database_url


class RoleAccessTests(unittest.TestCase):
    @classmethod
    def tearDownClass(cls):
        with app.app_context():
            db.session.remove()
            db.engine.dispose()

    def setUp(self):
        app.config["TESTING"] = True
        with app.app_context():
            db.drop_all()
            db.create_all()
            self.admin = User(
                username="administrator",
                password=generate_password_hash("test-password"),
                role=SENIOR_ANALYST_ROLE,
            )
            self.analyst = User(
                username="analyst",
                password=generate_password_hash("test-password"),
                role=SECURITY_ANALYST_ROLE,
            )
            self.other_analyst = User(
                username="other-analyst",
                password=generate_password_hash("test-password"),
                role=SECURITY_ANALYST_ROLE,
            )
            db.session.add_all([self.admin, self.analyst, self.other_analyst])
            db.session.flush()
            self.pending_entry = AuditLog(
                url="https://pending.example/path",
                verdict=UNREVIEWED_VERDICT,
                analyst_id=self.analyst.id,
                evidence_json="[]",
                decision_history_json="[]",
            )
            self.other_entry = AuditLog(
                url="https://other.example/path",
                verdict="SAFE",
                analyst_notes="Existing analyst assessment note",
                analyst_id=self.other_analyst.id,
                reviewer_id=self.other_analyst.id,
                reviewed_at=datetime.now(timezone.utc).replace(tzinfo=None),
                evidence_json="[]",
                decision_history_json="[]",
            )
            self.other_pending_entry = AuditLog(
                url="https://other-pending.example/path",
                verdict=UNREVIEWED_VERDICT,
                analyst_id=self.other_analyst.id,
                evidence_json="[]",
                decision_history_json="[]",
            )
            db.session.add_all(
                [self.pending_entry, self.other_entry, self.other_pending_entry]
            )
            db.session.commit()
            self.admin_id = self.admin.id
            self.analyst_id = self.analyst.id
            self.other_analyst_id = self.other_analyst.id
            self.pending_entry_id = self.pending_entry.id
            self.other_entry_id = self.other_entry.id
            self.other_pending_entry_id = self.other_pending_entry.id

    def _login(self, username):
        client = app.test_client()
        client.get("/login")
        with client.session_transaction() as session:
            csrf_token = session["csrf_token"]
        response = client.post(
            "/login",
            data={
                "username": username,
                "password": "test-password",
                "csrf_token": csrf_token,
            },
        )
        self.assertEqual(response.status_code, 302)
        with client.session_transaction() as session:
            csrf_token = session["csrf_token"]
        return client, csrf_token

    def test_weekly_submission_chart_omits_weeks_without_submissions(self):
        fixed_time = datetime(2026, 12, 7, 12)
        with app.app_context():
            self.pending_entry.timestamp = fixed_time
            db.session.add_all(
                [
                    AuditLog(
                        url=f"https://week-{index}.example/path",
                        analyst_id=self.analyst_id,
                        timestamp=fixed_time - timedelta(weeks=2),
                        evidence_json="[]",
                        decision_history_json="[]",
                    )
                    for index in range(2)
                ]
            )
            db.session.commit()

        client, _ = self._login("analyst")
        with patch.object(app_module, "utc_now", return_value=fixed_time):
            dashboard = client.get("/dashboard")

        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b"3 total submissions in the last 8 weeks", dashboard.data)
        self.assertIn(b">Nov 23</span>", dashboard.data)
        self.assertIn(b">Dec 07</span>", dashboard.data)
        self.assertNotIn(b"Nov 30", dashboard.data)
        self.assertIn(b">2</strong>", dashboard.data)
        self.assertIn(b">1</strong>", dashboard.data)

    def test_analyst_history_is_limited_to_own_reviewed_records(self):
        client, csrf_token = self._login("analyst")

        dashboard = client.get("/dashboard")
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b"<h1>Dashboard</h1>", dashboard.data)
        self.assertIn(b'class="junior-dashboard-intro"', dashboard.data)
        self.assertIn(b"Analyze URL", dashboard.data)
        self.assertIn(b"Items in your queue", dashboard.data)
        self.assertIn(b"Needs recheck", dashboard.data)
        self.assertIn(
            b'<a class="panel stat-card stat-card-link" href="/queue">',
            dashboard.data,
        )
        self.assertIn(
            b'<a class="panel stat-card stat-card-link" href="/audit-log">',
            dashboard.data,
        )
        self.assertIn(b"Submissions per week", dashboard.data)
        self.assertNotIn(b"<th>Submitted by</th>", dashboard.data)
        self.assertNotIn(b"Junior Analyst dashboard", dashboard.data)
        self.assertIn(b"Reviewed link history", dashboard.data)
        self.assertNotIn(b"pending.example", dashboard.data)
        self.assertNotIn(b"other-pending.example", dashboard.data)
        self.assertNotIn(b"other.example", dashboard.data)
        self.assertIn(b'<span class="nav-count">1</span>', dashboard.data)
        self.assertNotIn(b"Audit History", dashboard.data)
        analyst_history = client.get("/audit-log")
        self.assertEqual(analyst_history.status_code, 200)
        self.assertNotIn(b"other.example", analyst_history.data)
        self.assertNotIn(b"pending.example", analyst_history.data)
        queue = client.get("/queue")
        self.assertEqual(queue.status_code, 200)
        self.assertIn(b'<p class="eyebrow">Security operations center</p>', queue.data)
        self.assertIn(b"<h1>Analyst Queue</h1>", queue.data)
        self.assertIn(b"Review new URL submissions and senior feedback", queue.data)
        self.assertIn(b"Pending reviews", queue.data)
        self.assertIn(b"pending.example", queue.data)
        self.assertNotIn(b"other-pending.example", queue.data)
        self.assertIn(b"Not yet reviewed", queue.data)
        self.assertIn(b"data-open-evidence-review", queue.data)
        self.assertIn(b'aria-label="Details for https://pending.example/path"', queue.data)
        self.assertIn(b"Technical evidence", queue.data)
        self.assertIn(
            f'action="/review/{self.pending_entry_id}"'.encode(),
            queue.data,
        )
        self.assertEqual(client.get(f"/review/{self.pending_entry_id}").status_code, 200)
        self.assertEqual(client.get(f"/review/{self.other_entry_id}").status_code, 403)
        self.assertEqual(
            client.get(f"/review/{self.other_pending_entry_id}").status_code, 403
        )
        response = client.post(
            f"/review/{self.pending_entry_id}",
            data={
                "verdict": "SAFE",
                "analyst_notes": "Reviewed evidence",
                "csrf_token": csrf_token,
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.location, "/dashboard")
        dashboard = client.get("/dashboard")
        self.assertIn(b"Submissions per week", dashboard.data)
        self.assertNotIn(b"Verdict summary", dashboard.data)
        dashboard_history = client.get("/dashboard")
        self.assertIn(b"pending.example/path", dashboard_history.data)
        self.assertIn(b"Awaiting approval", dashboard_history.data)
        analyst_history = client.get("/audit-log")
        self.assertIn(b"pending.example/path", analyst_history.data)
        self.assertIn(b"Reviewed evidence", analyst_history.data)
        self.assertIn(b"data-open-evidence-review", analyst_history.data)
        self.assertNotIn(b"other.example/path", analyst_history.data)
        self.assertEqual(
            client.post(
                f"/review/{self.other_pending_entry_id}",
                data={
                    "verdict": "SAFE",
                    "analyst_notes": "Attempted cross-user review",
                    "csrf_token": csrf_token,
                },
            ).status_code,
            403,
        )

    def test_false_positive_flags_change_score_and_are_saved_in_review_history(self):
        with app.app_context():
            entry = db.session.get(AuditLog, self.pending_entry_id)
            entry.evidence_json = json.dumps(
                [
                    {
                        "category": "lookalike_domain",
                        "state": "flagged",
                        "title": "Possible look-alike domain",
                        "detail": "Domain resembles a known brand.",
                    },
                    {
                        "category": "suspicious_keywords",
                        "state": "flagged",
                        "title": "Suspicious keyword scan",
                        "detail": "Found login.",
                    },
                    {
                        "category": "threat_intelligence",
                        "state": "not_configured",
                        "title": "Threat-intelligence lookup",
                        "detail": "Not configured.",
                    },
                ]
            )
            db.session.commit()

        client, csrf_token = self._login("analyst")
        review_page = client.get(f"/review/{self.pending_entry_id}")
        self.assertIn(b">40</span><span>%</span>", review_page.data)
        self.assertIn(b"Suggested verdict: <strong data-risk-recommendation>SUSPICIOUS", review_page.data)
        self.assertIn(
            b'<option value="SUSPICIOUS" selected>SUSPICIOUS</option>',
            review_page.data,
        )
        self.assertIn(b'name="false_positive_categories"', review_page.data)
        self.assertIn(b"Mark as possible false positive", review_page.data)
        self.assertIn(b'data-verdict-select-id="verdict"', review_page.data)
        self.assertIn(b'class="verdict-form-fields"', review_page.data)

        invalid_flag = client.post(
            f"/review/{self.pending_entry_id}",
            data={
                "verdict": "SAFE",
                "analyst_notes": "Check the flagged signals.",
                "false_positive_categories": "threat_intelligence",
                "csrf_token": csrf_token,
            },
        )
        self.assertEqual(invalid_flag.status_code, 200)
        self.assertIn(b"Only flagged URL or domain signals", invalid_flag.data)

        response = client.post(
            f"/review/{self.pending_entry_id}",
            data={
                "verdict": "SAFE",
                "analyst_notes": "The look-alike signal is a false positive.",
                "false_positive_categories": "lookalike_domain",
                "csrf_token": csrf_token,
            },
        )
        self.assertEqual(response.status_code, 302)
        with app.app_context():
            entry = db.session.get(AuditLog, self.pending_entry_id)
            self.assertEqual(
                json.loads(entry.false_positive_categories_json),
                ["lookalike_domain"],
            )
            history = json.loads(entry.decision_history_json)
            self.assertEqual(history[0]["risk_score"], 15)
            self.assertEqual(history[0]["recommended_verdict"], "SUSPICIOUS")
            self.assertEqual(
                history[0]["false_positive_categories"], ["lookalike_domain"]
            )

        review_history = client.get(f"/review/{self.pending_entry_id}")
        self.assertIn(b"Possible false positives: lookalike domain", review_history.data)
        history_page = client.get("/audit-log")
        self.assertIn(b"pending.example/path", history_page.data)
        self.assertNotIn(b"other.example/path", history_page.data)
        self.assertIn(b"Possible false positives: lookalike domain", history_page.data)
        self.assertIn(b"Heuristic score: 15%", history_page.data)

        senior_client, senior_csrf_token = self._login("administrator")
        feedback = senior_client.post(
            f"/audit-log/{self.pending_entry_id}/feedback",
            data={
                "senior_feedback": "Please verify the reported brand match.",
                "csrf_token": senior_csrf_token,
            },
        )
        self.assertEqual(feedback.status_code, 302)
        recheck_page = client.get(f"/review/{self.pending_entry_id}")
        self.assertIn(b"Risk score", recheck_page.data)
        self.assertIn(b">15</span><span>%</span>", recheck_page.data)
        self.assertIn(b'value="lookalike_domain"', recheck_page.data)
        self.assertIn(b"checked", recheck_page.data)
        recheck = client.post(
            f"/review/{self.pending_entry_id}",
            data={
                "verdict": "SUSPICIOUS",
                "analyst_notes": "Verified the remaining risk signals.",
                "false_positive_categories": "lookalike_domain",
                "csrf_token": csrf_token,
            },
        )
        self.assertEqual(recheck.status_code, 302)
        with app.app_context():
            entry = db.session.get(AuditLog, self.pending_entry_id)
            history = json.loads(entry.decision_history_json)
            self.assertTrue(history[1]["feedback_recheck"])
            self.assertEqual(history[1]["risk_score"], 15)
            self.assertEqual(
                history[1]["false_positive_categories"], ["lookalike_domain"]
            )

    def test_senior_analyst_can_monitor_verdicts_but_cannot_edit_them(self):
        client, csrf_token = self._login("administrator")
        with app.app_context():
            entry = db.session.get(AuditLog, self.other_entry_id)
            entry.decision_history_json = json.dumps(
                [
                    {
                        "verdict": "SAFE",
                        "notes": "Previous analyst decision",
                        "reviewer": "other-analyst",
                        "timestamp": "2026-11-11T04:52:00Z",
                        "override": False,
                    }
                ]
            )
            db.session.add(
                AuditLog(
                    url="https://senior-evaluated.example/path",
                    verdict="SAFE",
                    analyst_id=self.other_analyst_id,
                    reviewer_id=self.admin_id,
                    reviewed_at=datetime.now(timezone.utc).replace(tzinfo=None),
                    evidence_json="[]",
                    decision_history_json="[]",
                )
            )
            db.session.commit()

        audit_log = client.get("/audit-log")
        self.assertEqual(audit_log.status_code, 200)
        self.assertIn(b"Audit history", audit_log.data)
        self.assertNotIn(b"pending.example", audit_log.data)
        self.assertIn(b"other.example", audit_log.data)
        self.assertNotIn(b"senior-evaluated.example", audit_log.data)
        self.assertIn(b"Existing analyst assessment note", audit_log.data)
        self.assertIn(b"Nov 11, 2026 04:52 UTC", audit_log.data)
        self.assertIn(b'aria-label="View all details for https://other.example/path"', audit_log.data)
        self.assertIn(b'aria-label="Close verdict record"', audit_log.data)
        self.assertIn(b"Technical evidence", audit_log.data)
        self.assertIn(b"Approve verdict", audit_log.data)
        self.assertIn(b"Send feedback to analyst", audit_log.data)
        self.assertIn(b'class="senior-review-toolbar"', audit_log.data)
        self.assertIn(b'class="evidence-review-lower-grid has-history"', audit_log.data)
        self.assertNotIn(b"Reviewed by</th>", audit_log.data)
        dashboard = client.get("/dashboard")
        self.assertIn(b"data-open-verdict-summary", dashboard.data)
        self.assertIn(
            b'<a class="panel stat-card stat-card-link" href="/reports">',
            dashboard.data,
        )
        self.assertIn(
            b'<a class="panel stat-card stat-card-link" href="/audit-log">',
            dashboard.data,
        )
        self.assertNotIn(b"senior-evaluated.example", dashboard.data)
        self.assertNotIn(b"Analyze URL", dashboard.data)
        self.assertNotIn(b"Unreviewed Queue", dashboard.data)
        self.assertEqual(client.get("/analyze").status_code, 403)
        self.assertEqual(client.get("/queue").status_code, 403)
        self.assertEqual(client.get(f"/review/{self.pending_entry_id}").status_code, 403)
        self.assertEqual(
            client.post(
                "/dashboard",
                data={"url": "https://not-allowed.example", "csrf_token": csrf_token},
            ).status_code,
            403,
        )
        self.assertNotIn(b"name=\"senior_feedback\"", dashboard.data)
        reports = client.get("/reports")
        self.assertEqual(reports.status_code, 200)
        self.assertNotIn(b"senior-evaluated.example", reports.data)
        self.assertIn(b"All 1 active analyst-reviewed records", reports.data)
        self.assertIn(b"Executive brief", reports.data)
        self.assertIn(b"Review activity", reports.data)
        self.assertIn(b"Senior approval rate", reports.data)
        self.assertIn(b"report-activity-chart", reports.data)
        self.assertNotIn(b"Verdict distribution", reports.data)
        self.assertIn(b"Download executive PDF", reports.data)
        self.assertIn(b"Download CSV data", reports.data)

        review_page = client.get(f"/review/{self.other_entry_id}")
        self.assertEqual(review_page.status_code, 200)
        self.assertNotIn(b'name="verdict"', review_page.data)
        self.assertNotIn(b"Override the recorded verdict", review_page.data)
        response = client.post(
            f"/review/{self.other_entry_id}",
            data={
                "verdict": "SUSPICIOUS",
                "analyst_notes": "Updated after review",
                "csrf_token": csrf_token,
            },
        )
        self.assertEqual(response.status_code, 403)
        with app.app_context():
            entry = db.session.get(AuditLog, self.other_entry_id)
            self.assertEqual(entry.verdict, "SAFE")

    def test_senior_feedback_is_saved_without_changing_the_analyst_verdict(self):
        analyst_client, analyst_csrf = self._login("analyst")
        reviewed = analyst_client.post(
            f"/review/{self.pending_entry_id}",
            data={
                "verdict": "SUSPICIOUS",
                "analyst_notes": "Initial analyst assessment",
                "csrf_token": analyst_csrf,
            },
        )
        self.assertEqual(reviewed.status_code, 302)

        senior_client, senior_csrf = self._login("administrator")
        response = senior_client.post(
            f"/audit-log/{self.pending_entry_id}/feedback",
            data={
                "senior_feedback": "Please verify the destination domain.",
                "csrf_token": senior_csrf,
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.location, "/audit-log")

        with app.app_context():
            entry = db.session.get(AuditLog, self.pending_entry_id)
            self.assertEqual(entry.analyst.username, "analyst")
            self.assertEqual(entry.reviewer.username, "analyst")
            self.assertEqual(entry.verdict, "SUSPICIOUS")
            self.assertEqual(entry.senior_feedback, "Please verify the destination domain.")
            self.assertEqual(entry.feedback_author.username, "administrator")
            self.assertIsNotNone(entry.feedback_at)
            self.assertEqual(entry.senior_review_status, "FEEDBACK_REQUIRED")
            history = json.loads(entry.decision_history_json)
            self.assertEqual(len(history), 1)
            self.assertEqual(history[0]["reviewer"], "analyst")

        dashboard = senior_client.get("/dashboard")
        self.assertIn(b"SUSPICIOUS", dashboard.data)
        audit_log = senior_client.get("/audit-log")
        self.assertIn(b"Please verify the destination domain.", audit_log.data)
        self.assertIn(b"FOR CHECKING", audit_log.data)
        feedback_textarea = audit_log.data.split(
            f'<textarea id="senior-feedback-{self.pending_entry_id}"'.encode(),
            1,
        )[1].split(b"</textarea>", 1)[0]
        self.assertNotIn(b"Please verify the destination domain.", feedback_textarea)
        reports = senior_client.get("/reports")
        self.assertIn(b"Returned for recheck", reports.data)
        self.assertIn(b">1<", reports.data)
        analyst_review = analyst_client.get(f"/review/{self.pending_entry_id}")
        self.assertIn(b"Please verify the destination domain.", analyst_review.data)
        self.assertIn(b"Resubmit for senior approval", analyst_review.data)
        analyst_queue = analyst_client.get("/queue")
        self.assertIn(b"Recheck requested", analyst_queue.data)
        self.assertIn(b"analyst-feedback-card", analyst_queue.data)
        self.assertIn(b"Feedback to recheck", analyst_queue.data)
        self.assertIn(b"Please verify the destination domain.", analyst_queue.data)
        self.assertIn(b"Recheck required", analyst_queue.data)
        history_column = analyst_queue.data.index(
            b'class="verdict-summary-signals analyst-review-history"'
        )
        feedback_card = analyst_queue.data.index(
            b'class="senior-feedback-summary analyst-feedback-card"'
        )
        recheck_instructions = analyst_queue.data.index(
            b'class="analyst-recheck-instructions"'
        )
        review_form = analyst_queue.data.index(b'id="verdict-review-form-')
        self.assertLess(history_column, feedback_card)
        self.assertLess(feedback_card, recheck_instructions)
        self.assertLess(recheck_instructions, review_form)
        self.assertIn(b"Check the senior analyst's feedback", analyst_queue.data)
        analyst_history = analyst_client.get("/audit-log")
        self.assertIn(b"Please verify the destination domain.", analyst_history.data)
        self.assertIn(b"Feedback to recheck", analyst_history.data)
        self.assertEqual(
            senior_client.post(
                f"/audit-log/{self.pending_entry_id}/approve",
                data={"csrf_token": senior_csrf},
            ).status_code,
            409,
        )

        updated = analyst_client.post(
            f"/review/{self.pending_entry_id}",
            data={
                "verdict": "SAFE",
                "analyst_notes": "Verified the destination domain.",
                "csrf_token": analyst_csrf,
            },
        )
        self.assertEqual(updated.status_code, 302)
        with app.app_context():
            entry = db.session.get(AuditLog, self.pending_entry_id)
            self.assertEqual(entry.verdict, "SAFE")
            self.assertEqual(
                entry.senior_review_status, SENIOR_REVIEW_RESUBMITTED
            )
            history = json.loads(entry.decision_history_json)
            self.assertEqual(len(history), 2)
            self.assertTrue(history[1]["feedback_recheck"])
            self.assertEqual(
                app_module._reports_summary()["awaiting_approval_count"], 2
            )

        senior_audit_after_recheck = senior_client.get("/audit-log")
        self.assertIn(b"Awaiting 2nd approval", senior_audit_after_recheck.data)
        self.assertIn(
            b"Junior recheck submitted \xe2\x80\x94 awaiting your 2nd approval",
            senior_audit_after_recheck.data,
        )
        self.assertIn(b"Approve verdict", senior_audit_after_recheck.data)
        self.assertIn(
            b"Recheck submitted \xe2\x80\x94 awaiting 2nd approval",
            analyst_client.get("/dashboard").data,
        )

        second_feedback = senior_client.post(
            f"/audit-log/{self.pending_entry_id}/feedback",
            data={
                "senior_feedback": "Please confirm the replacement URL.",
                "csrf_token": senior_csrf,
            },
        )
        self.assertEqual(second_feedback.status_code, 302)
        second_recheck = analyst_client.post(
            f"/review/{self.pending_entry_id}",
            data={
                "verdict": "SAFE",
                "analyst_notes": "Confirmed the replacement URL.",
                "csrf_token": analyst_csrf,
            },
        )
        self.assertEqual(second_recheck.status_code, 302)
        with app.app_context():
            entry = db.session.get(AuditLog, self.pending_entry_id)
            self.assertEqual(
                entry.senior_review_status, SENIOR_REVIEW_RESUBMITTED
            )
            history = json.loads(entry.decision_history_json)
            self.assertEqual(len(history), 3)
            self.assertTrue(history[2]["feedback_recheck"])

        third_round_audit = senior_client.get("/audit-log")
        self.assertIn(b"Awaiting 3rd approval", third_round_audit.data)
        self.assertIn(
            b"Junior recheck submitted \xe2\x80\x94 awaiting your 3rd approval",
            third_round_audit.data,
        )
        self.assertIn(
            b"Recheck submitted \xe2\x80\x94 awaiting 3rd approval",
            analyst_client.get("/dashboard").data,
        )

        approved = senior_client.post(
            f"/audit-log/{self.pending_entry_id}/approve",
            data={"csrf_token": senior_csrf},
        )
        self.assertEqual(approved.status_code, 302)
        with app.app_context():
            entry = db.session.get(AuditLog, self.pending_entry_id)
            self.assertEqual(entry.verdict, "SAFE")
            self.assertEqual(entry.senior_review_status, "APPROVED")
        self.assertIn(
            f"Your verdict for record #{self.pending_entry_id} was approved.".encode(),
            analyst_client.get("/dashboard").data,
        )
        self.assertEqual(
            analyst_client.post(
                f"/review/{self.pending_entry_id}",
                data={
                    "verdict": "SCAM / FRAUD",
                    "analyst_notes": "Attempt to edit approved verdict",
                    "csrf_token": analyst_csrf,
                },
            ).status_code,
            403,
        )

    def test_notifications_follow_roles_and_are_marked_read_per_user(self):
        analyst_client, analyst_csrf = self._login("analyst")
        senior_client, senior_csrf = self._login("administrator")

        submitted = analyst_client.post(
            f"/review/{self.pending_entry_id}",
            data={
                "verdict": "SAFE",
                "analyst_notes": "Reviewed submitted evidence",
                "csrf_token": analyst_csrf,
            },
        )
        self.assertEqual(submitted.status_code, 302)

        senior_dashboard = senior_client.get("/dashboard")
        self.assertIn(
            f"analyst submitted SAFE for record #{self.pending_entry_id}".encode(),
            senior_dashboard.data,
        )
        analyst_dashboard = analyst_client.get("/dashboard")
        self.assertNotIn(b"analyst submitted SAFE", analyst_dashboard.data)

        feedback = senior_client.post(
            f"/audit-log/{self.pending_entry_id}/feedback",
            data={
                "senior_feedback": "Please verify the destination domain.",
                "csrf_token": senior_csrf,
            },
        )
        self.assertEqual(feedback.status_code, 302)
        analyst_dashboard = analyst_client.get("/dashboard")
        self.assertIn(b"Senior feedback is waiting on record", analyst_dashboard.data)
        self.assertIn(b'class="notification-badge"', analyst_dashboard.data)

        with app.app_context():
            senior_notifications = Notification.query.filter_by(
                recipient_id=self.admin_id,
                event_type="verdict_team",
            ).all()
            senior_notification_id = senior_notifications[0].id
            analyst_notification = Notification.query.filter_by(
                recipient_id=self.analyst_id,
                event_type="verdict_feedback",
            ).one()
            analyst_notification_id = analyst_notification.id
            self.assertEqual(len(senior_notifications), 2)
            self.assertTrue(
                all(notification.read_at is None for notification in senior_notifications)
            )
            self.assertIsNone(analyst_notification.read_at)

        marked = analyst_client.post(
            "/notifications/read",
            data={"csrf_token": analyst_csrf, "next": "/dashboard"},
        )
        self.assertEqual(marked.status_code, 302)
        self.assertEqual(marked.location, "/dashboard")
        self.assertNotIn(
            b'class="notification-badge"',
            analyst_client.get("/dashboard").data,
        )
        other_client, other_csrf = self._login("other-analyst")
        self.assertEqual(
            other_client.post(
                f"/notifications/{analyst_notification_id}/open",
                data={"csrf_token": other_csrf},
            ).status_code,
            404,
        )
        with app.app_context():
            analyst_notification = db.session.get(
                Notification, analyst_notification_id
            )
            senior_notifications = Notification.query.filter_by(
                recipient_id=self.admin_id,
                event_type="verdict_team",
            ).all()
            self.assertIsNotNone(analyst_notification.read_at)
            self.assertTrue(
                all(notification.read_at is None for notification in senior_notifications)
            )

        opened_analyst = analyst_client.post(
            f"/notifications/{analyst_notification_id}/open",
            data={"csrf_token": analyst_csrf},
        )
        self.assertEqual(opened_analyst.status_code, 302)
        self.assertEqual(
            opened_analyst.location,
            f"/audit-log?open_record={self.pending_entry_id}",
        )
        analyst_record_page = analyst_client.get(opened_analyst.location)
        self.assertEqual(analyst_record_page.status_code, 200)
        self.assertIn(
            f'id="evidence-review-{self.pending_entry_id}"'.encode(),
            analyst_record_page.data,
        )

        opened_senior = senior_client.post(
            f"/notifications/{senior_notification_id}/open",
            data={"csrf_token": senior_csrf},
        )
        self.assertEqual(opened_senior.status_code, 302)
        self.assertEqual(
            opened_senior.location,
            f"/audit-log?open_record={self.pending_entry_id}",
        )
        senior_record_page = senior_client.get(opened_senior.location)
        self.assertEqual(senior_record_page.status_code, 200)
        self.assertIn(
            f'id="evidence-review-{self.pending_entry_id}"'.encode(),
            senior_record_page.data,
        )

    def test_account_notifications_reach_admin_peers_and_new_user(self):
        with app.app_context():
            second_admin = User(
                username="second-admin",
                password=generate_password_hash("test-password"),
                role=SENIOR_ANALYST_ROLE,
            )
            db.session.add(second_admin)
            db.session.commit()
            second_admin_id = second_admin.id

        admin_client, admin_csrf = self._login("administrator")
        response = admin_client.post(
            "/admin",
            data={
                "action": "create_user",
                "new_username": "new-analyst",
                "new_password": "Strong-Account-2026!",
                "new_role": SECURITY_ANALYST_ROLE,
                "csrf_token": admin_csrf,
            },
        )
        self.assertEqual(response.status_code, 302)

        with app.app_context():
            new_user = User.query.filter_by(username="new-analyst").one()
            self.assertIsNotNone(
                Notification.query.filter_by(
                    recipient_id=second_admin_id,
                    event_type="account_team",
                ).one_or_none()
            )
            personal_notification = Notification.query.filter_by(
                recipient_id=new_user.id,
                event_type="account_personal",
            ).one()
            self.assertEqual(
                personal_notification.message,
                "Your WebGuard account has been created.",
            )

    def test_senior_analyst_can_assign_only_the_two_defined_roles(self):
        client, csrf_token = self._login("administrator")
        response = client.post(
            "/admin",
            data={
                "user_id": self.analyst_id,
                "role": SENIOR_ANALYST_ROLE,
                "csrf_token": csrf_token,
            },
        )
        self.assertEqual(response.status_code, 302)
        admin_page = client.get("/admin")
        self.assertIn(SECURITY_ANALYST_ROLE.encode(), admin_page.data)
        self.assertIn(b"Junior Analyst", admin_page.data)
        self.assertIn(SENIOR_ANALYST_ROLE.encode(), admin_page.data)
        self.assertIn(b"data-edit-role", admin_page.data)
        self.assertIn(b"data-save-role", admin_page.data)
        self.assertIn(b"data-role-select hidden", admin_page.data)
        admin_html = b" ".join(admin_page.data.split())
        self.assertIn(
            b'data-save-role name="action" value="update_role" hidden',
            admin_html,
        )
        self.assertIn(b"data-account-status-action", admin_page.data)
        self.assertIn(b"data-action-confirmation", admin_page.data)
        self.assertIn(b"data-confirm-action", admin_page.data)
        self.assertIn(b"data-cancel-icon", admin_page.data)
        self.assertNotIn(b"Viewer/User", admin_page.data)
        with app.app_context():
            analyst = db.session.get(User, self.analyst_id)
            self.assertEqual(analyst.role, SENIOR_ANALYST_ROLE)

    def test_authenticated_pages_render_confirmation_dialog_for_sign_out(self):
        client, _csrf_token = self._login("administrator")

        response = client.get("/dashboard")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b'data-theme-toggle', response.data)
        self.assertIn(b'class="logout-form"', response.data)
        self.assertIn(b'data-action-confirmation', response.data)
        self.assertIn(b'data-confirmation-title', response.data)
        self.assertIn(b'data-cancel-confirmation', response.data)
        self.assertIn(b'data-confirm-action', response.data)

    def test_queue_renders_responsive_table_and_structured_submission_time(self):
        client, _csrf_token = self._login("analyst")

        response = client.get("/queue")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b'class="queue-table"', response.data)
        self.assertIn(b'class="queue-date-column"', response.data)
        self.assertIn(b'<th>Submitted</th>', response.data)
        self.assertIn(b'<th>Details</th>', response.data)
        self.assertIn('aria-hidden="true">ⓘ</span></button>'.encode(), response.data)
        self.assertIn(b'title="Details"', response.data)
        self.assertNotIn(b'<th>Submitted by</th>', response.data)
        self.assertIn(b'<time datetime=', response.data)
        self.assertIn(b'pending.example/path', response.data)
        modal_options = response.data.split(
            f'<select id="verdict-{self.pending_entry_id}"'.encode(), 1
        )[1].split(b"</select>", 1)[0]
        for verdict in ANALYST_VERDICT_OPTIONS:
            self.assertIn(f'<option value="{verdict}"'.encode(), modal_options)
        self.assertNotIn(b"PHISHING / CREDENTIAL THEFT", modal_options)

    def test_queue_pagination_shows_all_pending_records(self):
        with app.app_context():
            timestamp = db.session.get(AuditLog, self.pending_entry_id).timestamp
            db.session.add_all(
                [
                    AuditLog(
                        url=f"https://queue-{index:02}.example/path",
                        verdict=UNREVIEWED_VERDICT,
                        analyst_id=self.analyst_id,
                        evidence_json="[]",
                        decision_history_json="[]",
                        timestamp=timestamp + timedelta(seconds=index + 1),
                    )
                    for index in range(20)
                ]
            )
            db.session.commit()

        client, _csrf_token = self._login("analyst")
        first_page = client.get("/queue")
        self.assertEqual(first_page.status_code, 200)
        self.assertIn(b"queue-19.example/path", first_page.data)
        self.assertLess(
            first_page.data.index(b"queue-19.example/path"),
            first_page.data.index(b"queue-18.example/path"),
        )

        response = client.get("/queue?page=2")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Page 2 of 2", response.data)
        self.assertIn(b"21 URL(s)", response.data)
        self.assertIn(b"pending.example/path", response.data)
        self.assertNotIn(b"queue-00.example/path", response.data)

    def test_junior_dashboard_charts_weekly_submissions_and_limits_history_preview(self):
        with app.app_context():
            timestamp = datetime.now(timezone.utc).replace(tzinfo=None)
            db.session.add_all(
                [
                    AuditLog(
                        url=f"https://weekly-history-{index:02}.example/path",
                        verdict="SAFE",
                        analyst_id=self.analyst_id,
                        reviewer_id=self.analyst_id,
                        reviewed_at=timestamp - timedelta(weeks=index),
                        timestamp=timestamp - timedelta(weeks=index),
                        evidence_json="[]",
                        decision_history_json="[]",
                    )
                    for index in range(7)
                ]
            )
            db.session.commit()

        client, _csrf_token = self._login("analyst")
        response = client.get("/dashboard")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Submissions per week", response.data)
        self.assertIn(b"8 total submissions in the last 8 weeks", response.data)
        self.assertIn(b"weekly-history-00.example/path", response.data)
        self.assertIn(b"weekly-history-04.example/path", response.data)
        self.assertNotIn(b"weekly-history-05.example/path", response.data)
        history_panel_start = response.data.index(
            b'class="panel junior-history-panel"'
        )
        history_body_start = response.data.index(b"<tbody>", history_panel_start)
        history_body_end = response.data.index(b"</tbody>", history_body_start)
        history_body = response.data[history_body_start:history_body_end]
        self.assertEqual(history_body.count(b"<tr>"), 5)

    def test_senior_dashboard_shows_only_the_latest_five_verdicts(self):
        with app.app_context():
            timestamp = datetime.now(timezone.utc).replace(tzinfo=None)
            db.session.add_all(
                [
                    AuditLog(
                        url=f"https://history-{index:02}.example/path",
                        verdict="SAFE",
                        analyst_id=self.analyst_id,
                        reviewer_id=self.analyst_id,
                        reviewed_at=timestamp + timedelta(seconds=index),
                        timestamp=timestamp + timedelta(seconds=index),
                        evidence_json="[]",
                        decision_history_json="[]",
                    )
                    for index in range(11)
                ]
            )
            db.session.commit()

        client, _csrf_token = self._login("administrator")
        dashboard = client.get("/dashboard")

        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b"Showing the latest five analyst verdicts", dashboard.data)
        self.assertEqual(dashboard.data.count(b"verdict-details-button"), 5)
        for index in range(6, 11):
            self.assertIn(f"history-{index:02}.example/path".encode(), dashboard.data)
        for index in range(6):
            self.assertNotIn(f"history-{index:02}.example/path".encode(), dashboard.data)
        self.assertNotIn(b"Recent submissions pages", dashboard.data)

    def test_new_verdict_archives_oldest_records_after_the_active_limit(self):
        with app.app_context():
            timestamp = datetime.now(timezone.utc).replace(tzinfo=None)
            entries = [
                AuditLog(
                    url=f"https://archive-cap-{index:03}.example/path",
                    verdict="SAFE",
                    analyst_notes=f"Archived review notes {index}",
                    analyst_id=self.analyst_id,
                    reviewer_id=self.analyst_id,
                    reviewed_at=timestamp - timedelta(days=200 - index),
                    timestamp=timestamp - timedelta(days=200 - index),
                    evidence_json="[]",
                    decision_history_json="[]",
                )
                for index in range(100)
            ]
            db.session.add_all(entries)
            db.session.flush()
            db.session.add(
                Notification(
                    recipient_id=self.admin_id,
                    event_type="verdict_team",
                    message="Old verdict notification",
                    audit_id=entries[0].id,
                )
            )
            db.session.commit()

        analyst_client, csrf_token = self._login("analyst")
        response = analyst_client.post(
            f"/review/{self.pending_entry_id}",
            data={
                "verdict": "SAFE",
                "analyst_notes": "Reviewed after archive limit test",
                "csrf_token": csrf_token,
            },
        )

        self.assertEqual(response.status_code, 302)
        with app.app_context():
            self.assertEqual(
                AuditLog.query.filter(AuditLog.verdict.in_(AUDIT_VERDICTS)).count(),
                100,
            )
            archived = ArchivedAuditLog.query.order_by(
                ArchivedAuditLog.reviewed_at
            ).all()
            self.assertEqual(len(archived), 2)
            self.assertEqual(
                [entry.url for entry in archived],
                [
                    "https://archive-cap-000.example/path",
                    "https://archive-cap-001.example/path",
                ],
            )
            self.assertEqual(archived[0].analyst_notes, "Archived review notes 0")
            self.assertEqual(
                Notification.query.filter_by(audit_id=archived[0].id).count(),
                0,
            )
            self.assertEqual(
                AuditLog.query.filter_by(verdict=UNREVIEWED_VERDICT).count(),
                1,
            )
            self.assertEqual(_archive_excess_verdicts(), 0)

        admin_client, _csrf_token = self._login("administrator")
        history = admin_client.get("/audit-log")
        self.assertNotIn(b"archive-cap-000.example", history.data)

    def test_admin_user_table_is_paginated(self):
        with app.app_context():
            db.session.add_all(
                [
                    User(
                        username=f"pagination-user-{index:02}",
                        password=generate_password_hash("test-password"),
                        role=SECURITY_ANALYST_ROLE,
                    )
                    for index in range(18)
                ]
            )
            db.session.commit()

        client, _csrf_token = self._login("administrator")
        response = client.get("/admin?page=2")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Page 2 of 2", response.data)
        self.assertIn(b"21 account(s)", response.data)
        self.assertIn(b"pagination-user-17", response.data)
        self.assertNotIn(b"pagination-user-16", response.data)

    def test_audit_history_renders_spaced_table_and_structured_submission_time(self):
        client, _csrf_token = self._login("administrator")

        response = client.get("/audit-log")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b'class="audit-history-table"', response.data)
        self.assertIn(b'class="audit-url-column"', response.data)
        self.assertIn(b'<dt>Submitted</dt>', response.data)
        self.assertNotIn(b'pending.example/path', response.data)
        self.assertIn(b'other.example/path', response.data)

    def test_audit_history_searches_url_and_notes_and_filters_exact_verdict(self):
        with app.app_context():
            timestamp = datetime.now(timezone.utc).replace(tzinfo=None)
            db.session.add(
                AuditLog(
                    url="https://filter-target.example/path",
                    verdict="SUSPICIOUS",
                    analyst_notes="notes-only-search-marker",
                    analyst_id=self.analyst_id,
                    reviewer_id=self.analyst_id,
                    timestamp=timestamp,
                    reviewed_at=timestamp,
                    evidence_json="[]",
                    decision_history_json="[]",
                )
            )
            db.session.add_all(
                [
                    AuditLog(
                        url="http://testsafebrowsing.example/path",
                        verdict=verdict,
                        analyst_id=self.analyst_id,
                        reviewer_id=self.analyst_id,
                        timestamp=timestamp + timedelta(seconds=index + 1),
                        reviewed_at=timestamp + timedelta(seconds=index + 1),
                        evidence_json="[]",
                        decision_history_json="[]",
                    )
                    for index, verdict in enumerate(("SAFE", "SUSPICIOUS"))
                ]
            )
            db.session.commit()

        client, _csrf_token = self._login("administrator")
        url_match = client.get("/audit-log?q=filter-target")
        notes_match = client.get("/audit-log?q=notes-only-search-marker")
        verdict_text_search = client.get("/audit-log?q=SUSPICIOUS")
        safe_filter = client.get("/audit-log?verdict=SAFE")
        combined_filters = client.get(
            "/audit-log?q=filter-target&verdict=SAFE"
        )
        safe_url_and_verdict = client.get("/audit-log?q=safe&verdict=safe")

        self.assertIn(b"Search URL or notes", url_match.data)
        self.assertIn(b">Filter</button>", url_match.data)
        self.assertIn(b"filter-target.example/path", url_match.data)
        self.assertIn(b"filter-target.example/path", notes_match.data)
        self.assertNotIn(b"filter-target.example/path", verdict_text_search.data)
        self.assertIn(b"other.example/path", safe_filter.data)
        self.assertNotIn(b"filter-target.example/path", safe_filter.data)
        self.assertIn(
            b"No audit records match these filters.", combined_filters.data
        )
        safe_results = safe_url_and_verdict.data.split(b"<tbody>", 1)[1].split(
            b"</tbody>", 1
        )[0]
        self.assertEqual(safe_results.count(b"<tr>"), 1)
        self.assertIn(b'data-verdict="SAFE"', safe_results)
        self.assertNotIn(b'data-verdict="SUSPICIOUS"', safe_results)

    def test_audit_history_can_choose_filtered_complete_or_single_pdf_download(self):
        client, _csrf_token = self._login("administrator")

        history = client.get("/audit-log")
        self.assertEqual(history.status_code, 200)
        self.assertIn(b'audit-history-toolbar', history.data)
        self.assertIn(b'audit-history-export', history.data)
        self.assertIn(b'<option value="filtered">Current filtered history</option>', history.data)
        self.assertIn(b'<option value="all">All available history</option>', history.data)
        self.assertIn(b'audit-history-download-button', history.data)
        self.assertIn(b'audit-history-pdf-button', history.data)

        filtered_pdf = client.get("/audit-log/download.pdf?scope=filtered&verdict=SAFE")
        complete_pdf = client.get("/audit-log/download.pdf?scope=all")
        single_pdf = client.get(
            f"/audit-log/download.pdf?scope=record&record_id={self.other_entry_id}"
        )

        for response in (filtered_pdf, complete_pdf, single_pdf):
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.mimetype, "application/pdf")
            self.assertTrue(response.data.startswith(b"%PDF-"))
            self.assertIn(b"WebGuard Audit History", response.data)

        self.assertIn(
            "attachment; filename=",
            filtered_pdf.headers["Content-Disposition"],
        )
        self.assertIn(
            "attachment; filename=",
            complete_pdf.headers["Content-Disposition"],
        )
        self.assertIn(
            f"record-{self.other_entry_id}.pdf",
            single_pdf.headers["Content-Disposition"],
        )

        analyst_client, _csrf_token = self._login("analyst")
        self.assertEqual(
            analyst_client.get(
                f"/audit-log/download.pdf?scope=record&record_id={self.other_entry_id}"
            ).status_code,
            404,
        )

    def test_admin_can_archive_and_restore_audit_record(self):
        admin_client, csrf_token = self._login("administrator")

        history = admin_client.get("/audit-log")
        self.assertIn(b"audit-history-archive-button", history.data)
        self.assertIn(b"href=\"/audit-archive\"", history.data)

        archive_response = admin_client.post(
            f"/audit-log/{self.other_entry_id}/archive",
            data={"csrf_token": csrf_token},
        )
        self.assertEqual(archive_response.status_code, 302)

        with app.app_context():
            self.assertIsNone(db.session.get(AuditLog, self.other_entry_id))
            archived = db.session.get(ArchivedAuditLog, self.other_entry_id)
            self.assertIsNotNone(archived)
            self.assertLessEqual(
                (utc_now() - archived.archived_at).days,
                0,
            )

        archive_page = admin_client.get("/audit-archive")
        self.assertEqual(archive_page.status_code, 200)
        self.assertIn(b"other.example/path", archive_page.data)
        self.assertIn(b"Restore", archive_page.data)
        self.assertIn(b"10 days", archive_page.data)

        restore_response = admin_client.post(
            f"/audit-archive/{self.other_entry_id}/restore",
            data={"csrf_token": csrf_token},
        )
        self.assertEqual(restore_response.status_code, 302)

        with app.app_context():
            self.assertIsNotNone(db.session.get(AuditLog, self.other_entry_id))
            self.assertIsNone(
                db.session.get(ArchivedAuditLog, self.other_entry_id)
            )

    def test_archive_records_expire_after_ten_days(self):
        admin_client, _csrf_token = self._login("administrator")
        with app.app_context():
            entry = db.session.get(AuditLog, self.other_entry_id)
            archived = _copy_audit_to_archive(entry)
            archived.archived_at = utc_now() - timedelta(days=11)
            db.session.add(archived)
            db.session.commit()

        archive_page = admin_client.get("/audit-archive")
        self.assertEqual(archive_page.status_code, 200)
        self.assertNotIn(b"other.example/path", archive_page.data)
        with app.app_context():
            self.assertIsNone(
                db.session.get(ArchivedAuditLog, self.other_entry_id)
            )

    def test_senior_can_download_csv_report_safely(self):
        client, _csrf_token = self._login("administrator")

        with app.app_context():
            entry = db.session.get(AuditLog, self.other_entry_id)
            entry.analyst_notes = '=HYPERLINK("https://example.test")'
            db.session.commit()

        response = client.get("/reports/download.csv")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "text/csv")
        self.assertIn("attachment; filename=", response.headers["Content-Disposition"])
        self.assertIn(b"Submitted URL,Verdict,Analyst", response.data)
        self.assertIn(b"https://other.example/path", response.data)
        self.assertIn(b"'=HYPERLINK", response.data)
        self.assertNotIn(b"pending.example/path", response.data)
        analyst_client, _csrf_token = self._login("analyst")
        self.assertEqual(analyst_client.get("/reports/download.csv").status_code, 403)

    def test_reports_show_all_active_reviewed_url_verdict_records(self):
        with app.app_context():
            timestamp = datetime.now(timezone.utc).replace(tzinfo=None)
            db.session.add_all(
                [
                    AuditLog(
                        url=f"https://report-record-{index}.example/path",
                        verdict="SUSPICIOUS",
                        analyst_id=self.analyst_id,
                        reviewer_id=self.analyst_id,
                        timestamp=timestamp + timedelta(seconds=index),
                        reviewed_at=timestamp + timedelta(seconds=index),
                        evidence_json="[]",
                        decision_history_json="[]",
                    )
                    for index in range(6)
                ]
            )
            db.session.commit()

        client, _csrf_token = self._login("administrator")
        response = client.get("/reports")

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            b"All 7 active analyst-reviewed records from the audit history",
            response.data,
        )
        self.assertEqual(response.data.count(b'class="report-verdict-row"'), 7)
        self.assertIn(b"https://other.example/path", response.data)
        self.assertIn(b"https://report-record-5.example/path", response.data)
        self.assertIn(b"SUSPICIOUS", response.data)
        self.assertNotIn(b"https://pending.example/path", response.data)

        audit_history = client.get("/audit-log")
        self.assertIn(b"7 record(s)", audit_history.data)
        self.assertIn(b"https://report-record-0.example/path", audit_history.data)

    def test_senior_can_download_executive_pdf_report(self):
        client, _csrf_token = self._login("administrator")

        response = client.get("/reports/download.pdf")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/pdf")
        self.assertIn(
            'attachment; filename="webguard-executive-report.pdf"',
            response.headers["Content-Disposition"],
        )
        self.assertTrue(response.data.startswith(b"%PDF-"))
        self.assertIn(b"Senior Analyst Executive Report", response.data)
        self.assertIn(b"Daily review activity", response.data)
        analyst_client, _csrf_token = self._login("analyst")
        self.assertEqual(analyst_client.get("/reports/download.pdf").status_code, 403)

    def test_review_activity_report_shows_empty_period_message(self):
        client, _csrf_token = self._login("administrator")
        with app.app_context():
            entry = db.session.get(AuditLog, self.other_entry_id)
            entry.reviewed_at = (
                datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=8)
            )
            db.session.commit()

        response = client.get("/reports")

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            b"No verdicts were reviewed during this reporting period",
            response.data,
        )
        self.assertEqual(response.data.count(b'class="report-activity-day"'), 7)

    def test_analysis_automatically_checks_both_threat_services(self):
        client, csrf_token = self._login("analyst")
        analyze_page = client.get("/analyze")
        self.assertEqual(analyze_page.status_code, 200)
        self.assertNotIn(b"I agree", analyze_page.data)
        self.assertNotIn(b"share_with_virustotal", analyze_page.data)
        self.assertNotIn(b"share_with_urlhaus", analyze_page.data)

        with (
            patch.object(
                app_module,
                "lookup_virustotal",
                return_value={
                    "status": "listed",
                    "summary": "VirusTotal reports malicious activity.",
                },
            ) as virustotal_lookup,
            patch.object(
                app_module,
                "lookup_urlhaus",
                return_value={
                    "status": "not_listed",
                    "summary": "URLhaus found no known malware URLs.",
                },
            ) as urlhaus_lookup,
        ):
            response = client.post(
                "/analyze",
                data={
                    "url": "https://example.com/private/path?token=hidden",
                    "csrf_token": csrf_token,
                },
            )

        self.assertEqual(response.status_code, 302)
        virustotal_lookup.assert_called_once_with("example.com")
        urlhaus_lookup.assert_called_once_with("example.com")
        with app.app_context():
            entry = AuditLog.query.filter_by(
                url="https://example.com/private/path?token=hidden"
            ).one()
            evidence = json.loads(entry.evidence_json)
        threat_evidence = next(
            item for item in evidence if item["category"] == "threat_intelligence"
        )
        self.assertEqual(threat_evidence["state"], "flagged")
        self.assertIn("VirusTotal:", threat_evidence["detail"])
        self.assertIn("URLhaus:", threat_evidence["detail"])

    def test_suspending_blocks_sign_in_and_reactivation_restores_it(self):
        admin_client, admin_csrf = self._login("administrator")
        analyst_client, analyst_csrf = self._login("analyst")

        response = admin_client.post(
            "/admin",
            data={
                "action": "toggle_suspension",
                "user_id": self.analyst_id,
                "csrf_token": admin_csrf,
            },
        )
        self.assertEqual(response.status_code, 302)
        with app.app_context():
            analyst = db.session.get(User, self.analyst_id)
            self.assertTrue(analyst.is_suspended)

        self.assertEqual(analyst_client.get("/dashboard").status_code, 302)
        login_client = app.test_client()
        login_client.get("/login")
        with login_client.session_transaction() as session:
            login_csrf = session["csrf_token"]
        response = login_client.post(
            "/login",
            data={
                "username": "analyst",
                "password": "test-password",
                "csrf_token": login_csrf,
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"This account is suspended", response.data)

        response = admin_client.post(
            "/admin",
            data={
                "action": "toggle_suspension",
                "user_id": self.analyst_id,
                "csrf_token": admin_csrf,
            },
        )
        self.assertEqual(response.status_code, 302)
        with app.app_context():
            analyst = db.session.get(User, self.analyst_id)
            self.assertFalse(analyst.is_suspended)

        reactivated_client, _ = self._login("analyst")
        self.assertEqual(reactivated_client.get("/dashboard").status_code, 200)

    def test_only_senior_analyst_can_create_accounts(self):
        analyst_client, analyst_csrf = self._login("analyst")
        self.assertEqual(analyst_client.get("/register").status_code, 404)
        public_client = app.test_client()
        login_page = public_client.get("/login")
        self.assertEqual(login_page.status_code, 200)
        self.assertNotIn(b"Create an account", login_page.data)
        self.assertEqual(
            analyst_client.post(
                "/admin",
                data={
                    "csrf_token": analyst_csrf,
                    "action": "create_user",
                    "new_username": "new-analyst",
                    "new_password": "Asecure-pass1!",
                    "new_role": SECURITY_ANALYST_ROLE,
                },
            ).status_code,
            403,
        )

        senior_client, senior_csrf = self._login("administrator")
        response = senior_client.post(
            "/admin",
            data={
                "csrf_token": senior_csrf,
                "action": "create_user",
                "new_username": "new-analyst",
                "new_password": "Asecure-pass1!",
                "new_role": SECURITY_ANALYST_ROLE,
            },
        )
        self.assertEqual(response.status_code, 302)
        with app.app_context():
            new_user = User.query.filter_by(username="new-analyst").one()
            self.assertEqual(new_user.role, SECURITY_ANALYST_ROLE)
            self.assertNotEqual(new_user.password, "Asecure-pass1!")

    def test_account_creation_requires_password_policy(self):
        client, csrf_token = self._login("administrator")
        invalid_passwords = (
            "Short1!Aa",
            "lowercase123!",
            "UPPERCASE123!",
            "NoDigitsHere!!",
            "NoSpecialChar123",
        )
        for password in invalid_passwords:
            with self.subTest(password=password):
                response = client.post(
                    "/admin",
                    data={
                        "csrf_token": csrf_token,
                        "action": "create_user",
                        "new_username": "policy-test",
                        "new_password": password,
                        "new_role": SECURITY_ANALYST_ROLE,
                    },
                )
                self.assertEqual(response.status_code, 200)
                self.assertIn(b"Password must be at least 12 characters", response.data)
                with app.app_context():
                    self.assertIsNone(User.query.filter_by(username="policy-test").first())

    def test_previous_role_names_are_migrated_to_the_two_roles(self):
        with app.app_context():
            analyst = db.session.get(User, self.analyst_id)
            other_analyst = db.session.get(User, self.other_analyst_id)
            entry = db.session.get(AuditLog, self.other_entry_id)
            analyst.role = LEGACY_ADMINISTRATOR_ROLE
            other_analyst.role = LEGACY_VIEWER_ROLE
            entry.verdict = "CONFIRMED PHISHING"
            db.session.commit()
            migrate_database()
            db.session.refresh(analyst)
            db.session.refresh(other_analyst)
            db.session.refresh(entry)
            self.assertEqual(analyst.role, SENIOR_ANALYST_ROLE)
            self.assertEqual(other_analyst.role, SECURITY_ANALYST_ROLE)
            self.assertEqual(entry.verdict, "PHISHING / CREDENTIAL THEFT")

    def test_only_safe_and_suspicious_verdicts_can_be_recorded(self):
        client, csrf_token = self._login("analyst")
        review_page = client.get(f"/review/{self.pending_entry_id}")
        options_html = review_page.data.split(
            b'<select id="verdict"', 1
        )[1].split(b"</select>", 1)[0]
        self.assertEqual(len(ANALYST_VERDICT_OPTIONS), 2)
        for verdict in ANALYST_VERDICT_OPTIONS:
            with self.subTest(verdict=verdict):
                self.assertIn(f'<option value="{verdict}"'.encode(), options_html)
                response = client.post(
                    f"/review/{self.pending_entry_id}",
                    data={
                        "verdict": verdict,
                        "analyst_notes": f"Assessment: {verdict}",
                        "csrf_token": csrf_token,
                    },
                )
                self.assertEqual(response.status_code, 302)
                with app.app_context():
                    entry = db.session.get(AuditLog, self.pending_entry_id)
                    self.assertEqual(entry.verdict, verdict)
                    entry.verdict = UNREVIEWED_VERDICT
                    entry.analyst_notes = None
                    entry.reviewer_id = None
                    entry.reviewed_at = None
                    entry.decision_history_json = "[]"
                    db.session.commit()
            review_page = client.get(f"/review/{self.pending_entry_id}")

    def test_other_risk_categories_are_rejected_as_analyst_verdicts(self):
        client, csrf_token = self._login("analyst")
        response = client.post(
            f"/review/{self.pending_entry_id}",
            data={
                "verdict": "PHISHING / CREDENTIAL THEFT",
                "analyst_notes": "This category is no longer selectable.",
                "csrf_token": csrf_token,
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Select a valid risk verdict.", response.data)
        with app.app_context():
            entry = db.session.get(AuditLog, self.pending_entry_id)
            self.assertEqual(entry.verdict, UNREVIEWED_VERDICT)

    def test_last_senior_analyst_cannot_demote_themselves(self):
        client, csrf_token = self._login("administrator")
        response = client.post(
            "/admin",
            data={
                "user_id": self.admin_id,
                "role": SECURITY_ANALYST_ROLE,
                "csrf_token": csrf_token,
            },
        )
        self.assertEqual(response.status_code, 200)
        with app.app_context():
            senior_analyst = db.session.get(User, self.admin_id)
            self.assertEqual(senior_analyst.role, SENIOR_ANALYST_ROLE)


if __name__ == "__main__":
    unittest.main()
