"""Console authentication tests.

The console role picker used to be purely client-side decoration; these tests
pin the real session behavior: bootstrap admin creation, cookie-based login,
role enforcement on the upload route, and logout.
"""
from __future__ import annotations

import io
import json
import os
from datetime import timedelta
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from m7_core.database import get_db, init_db
from m8_ui_devops.auth import ensure_bootstrap_admin
from m8_ui_devops.cli import create_dashboard_app

BOOTSTRAP_PASSWORD = "auth-test-admin-pass"


class ConsoleAuthTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        tmp = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

        self._old_vault = os.environ.get("VAULT_STORAGE_PATH")
        os.environ["VAULT_STORAGE_PATH"] = str(tmp / "vault")
        self.addCleanup(self._restore_vault_env)
        os.environ["TRAC_BOOTSTRAP_ADMIN_PASSWORD"] = BOOTSTRAP_PASSWORD
        self.addCleanup(os.environ.pop, "TRAC_BOOTSTRAP_ADMIN_PASSWORD", None)

        self.engine = create_engine(
            f"sqlite:///{(tmp / 'auth_test.db').as_posix()}",
            connect_args={"check_same_thread": False},
        )
        init_db(self.engine)
        self.addCleanup(self.engine.dispose)
        self.session_factory = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)

        with self.session_factory() as db:
            ensure_bootstrap_admin(db)

        app = create_dashboard_app()
        self.addCleanup(app.dependency_overrides.clear)

        def override_get_db():
            db = self.session_factory()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = override_get_db
        self.client = TestClient(app)
        self.addCleanup(self.client.close)
        reports = mock.patch("m8_ui_devops.cli.DEFAULT_REPORTS_DIR", str(tmp / "reports"))
        reports.start()
        self.addCleanup(reports.stop)

    def _restore_vault_env(self):
        if self._old_vault is None:
            os.environ.pop("VAULT_STORAGE_PATH", None)
        else:
            os.environ["VAULT_STORAGE_PATH"] = self._old_vault

    def _login(self, username="admin", password=BOOTSTRAP_PASSWORD):
        return self.client.post(
            "/api/auth/login", json={"username": username, "password": password}
        )

    def _store_analysis(self):
        from m7_core.services.analysis_service import AnalysisService

        fixture = Path(__file__).resolve().parents[2] / "contract/examples/valid_synthetic_trojan_record.json"
        document = json.loads(fixture.read_text(encoding="utf-8"))
        with self.session_factory() as db:
            AnalysisService(db).persist_pipeline_result(document)
        return document

    def _private_read_paths(self, analysis_id):
        return (
            "/api/analyses",
            f"/api/analyses/{analysis_id}/view",
            f"/api/reports/{analysis_id}/pdf",
            f"/api/reports/{analysis_id}/html",
            "/api/health/sandbox",
        )

    def test_private_read_routes_require_authentication(self):
        document = self._store_analysis()
        for path in self._private_read_paths(document["analysis_id"]):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 401)
                self.assertNotIn(document["sample"]["sha256"], response.text)

    def test_read_routes_check_authentication_before_revealing_missing_analysis(self):
        response = self.client.get("/api/analyses/00000000-0000-4000-8000-000000000000/view")
        self.assertEqual(response.status_code, 401)

    def test_private_read_routes_reject_invalid_or_expired_sessions(self):
        from m7_core.api.auth import USER_SECRET, create_jwt_token
        from m8_ui_devops.auth import COOKIE_NAME

        document = self._store_analysis()
        claims = {"sub": "admin", "username": "admin", "role": "admin", "type": "user"}
        tokens = {
            "malformed": "not-a-jwt",
            "expired": create_jwt_token(claims, USER_SECRET, expires_delta=timedelta(minutes=-1)),
            "untrusted_signature": create_jwt_token(claims, "untrusted-test-signing-key"),
            "service_token": create_jwt_token({**claims, "type": "module"}, USER_SECRET),
        }
        for case, token in tokens.items():
            self.client.cookies.set(COOKIE_NAME, token)
            for path in self._private_read_paths(document["analysis_id"]):
                with self.subTest(case=case, path=path):
                    self.assertEqual(self.client.get(path).status_code, 401)

    def test_private_read_routes_forbid_unsupported_roles(self):
        from m7_core.api.auth import get_password_hash
        from m7_core.models.user import UserModel

        document = self._store_analysis()
        with self.session_factory() as db:
            db.add(UserModel(username="observer", hashed_password=get_password_hash("observer-test-password"), role="observer"))
            db.commit()
        self.assertEqual(self._login("observer", "observer-test-password").status_code, 200)
        for path in self._private_read_paths(document["analysis_id"]):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 403)

    def test_admin_can_read_analysis_and_download_reports(self):
        document = self._store_analysis()
        self.assertEqual(self._login().status_code, 200)
        analysis_id = document["analysis_id"]
        listing = self.client.get("/api/analyses")
        self.assertEqual(listing.status_code, 200)
        self.assertEqual(listing.json()[0]["analysis_id"], analysis_id)
        view = self.client.get(f"/api/analyses/{analysis_id}/view")
        self.assertEqual(view.status_code, 200)
        self.assertEqual(view.json()["document"]["sample"]["sha256"], document["sample"]["sha256"])
        pdf = self.client.get(f"/api/reports/{analysis_id}/pdf")
        self.assertEqual(pdf.status_code, 200)
        self.assertTrue(pdf.content.startswith(b"%PDF"))
        html = self.client.get(f"/api/reports/{analysis_id}/html")
        self.assertEqual(html.status_code, 200)
        self.assertIn(document["sample"]["sha256"], html.text)

    def test_analyst_can_read_analysis_and_download_reports(self):
        from m7_core.api.auth import get_password_hash
        from m7_core.models.user import UserModel

        document = self._store_analysis()
        with self.session_factory() as db:
            db.add(UserModel(username="reader", hashed_password=get_password_hash("reader-test-password"), role="analyst"))
            db.commit()
        self.assertEqual(self._login("reader", "reader-test-password").status_code, 200)
        for path in self._private_read_paths(document["analysis_id"]):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)

    def test_logout_removes_access_to_private_read_routes(self):
        document = self._store_analysis()
        self.assertEqual(self._login().status_code, 200)
        self.assertEqual(self.client.get("/api/analyses").status_code, 200)
        self.assertEqual(self.client.post("/api/auth/logout").status_code, 200)
        for path in self._private_read_paths(document["analysis_id"]):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 401)

    def test_private_responses_disable_browser_caching(self):
        document = self._store_analysis()
        login = self._login()
        self.assertEqual(login.headers.get("cache-control"), "no-store")
        for path in (*self._private_read_paths(document["analysis_id"]), "/api/auth/me"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).headers.get("cache-control"), "no-store")
        logout = self.client.post("/api/auth/logout")
        self.assertEqual(logout.headers.get("cache-control"), "no-store")
        self.assertEqual(self.client.get("/api/analyses").headers.get("cache-control"), "no-store")

    def test_login_shell_and_monitoring_probes_remain_public(self):
        for path in ("/", "/api/health", "/metrics", "/api/auth/me"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)

    def test_bootstrap_admin_is_created_once(self):
        from m7_core.models.user import UserModel

        with self.session_factory() as db:
            admin = db.query(UserModel).filter(UserModel.username == "admin").first()
            self.assertIsNotNone(admin)
            self.assertEqual(admin.role, "admin")
            # Second call must not duplicate or overwrite.
            ensure_bootstrap_admin(db)
            count = db.query(UserModel).count()
        self.assertEqual(count, 1)

    def test_me_reports_unauthenticated_without_session(self):
        res = self.client.get("/api/auth/me")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["authenticated"], False)

    def test_login_sets_httponly_session_cookie(self):
        res = self._login()
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["role"], "admin")
        cookie = res.headers.get("set-cookie", "")
        self.assertIn("trac_console_session=", cookie)
        self.assertIn("HttpOnly", cookie)

    def test_wrong_password_rejected(self):
        res = self._login(password="definitely-wrong")
        self.assertEqual(res.status_code, 401)

    def test_me_reports_session_after_login(self):
        self._login()
        res = self.client.get("/api/auth/me")
        self.assertEqual(res.json()["authenticated"], True)
        self.assertEqual(res.json()["username"], "admin")
        self.assertEqual(res.json()["role"], "admin")

    def test_upload_requires_authentication(self):
        res = self.client.post(
            "/api/samples/upload",
            files={"file": ("sample.bin", io.BytesIO(b"MZ\x90\x00" + b"\x00" * 64), "application/octet-stream")},
        )
        self.assertEqual(res.status_code, 401)

    def test_upload_succeeds_for_signed_in_analyst_role(self):
        from m7_core.models.user import UserModel
        from m7_core.api.auth import get_password_hash

        with self.session_factory() as db:
            db.add(
                UserModel(
                    username="analyst_one",
                    hashed_password=get_password_hash("analyst-pass-123"),
                    role="analyst",
                )
            )
            db.commit()

        self._login(username="analyst_one", password="analyst-pass-123")
        res = self.client.post(
            "/api/samples/upload",
            files={"file": ("sample.bin", io.BytesIO(b"MZ\x90\x00" + b"\x00" * 64), "application/octet-stream")},
        )
        # A garbage non-PE payload still passes authentication; the pipeline
        # decides the verdict. 4xx would mean auth rejected the request.
        self.assertNotEqual(res.status_code, 401)
        self.assertNotEqual(res.status_code, 403)

    def test_logout_clears_session(self):
        self._login()
        self.client.post("/api/auth/logout")
        res = self.client.get("/api/auth/me")
        self.assertEqual(res.json()["authenticated"], False)


if __name__ == "__main__":
    unittest.main()
