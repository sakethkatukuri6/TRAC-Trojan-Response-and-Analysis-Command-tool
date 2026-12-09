"""Tests for the M8 console wired to the real M7 pipeline result.

The console may only present evidence the pipeline actually produced, and it
must never present runtime facts that were not observed.
"""
from __future__ import annotations

import asyncio
import io
import os
from pathlib import Path
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from unittest import mock
import unittest
import zipfile

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from m7_core.database import get_db, init_db
from m7_core.services import pipeline_runner
from m8_ui_devops.cli import create_dashboard_app
from m8_ui_devops.evidence import (
    INTEL_NOT_ASSESSED,
    INTEL_NO_HITS,
    OBSERVED_SANDBOX_LABEL,
    SANDBOX_FAILED_LABEL,
    SANDBOX_NOT_CONFIGURED_LABEL,
    STATIC_EVIDENCE_LABEL,
    YARA_NOT_ASSESSED,
    YARA_NO_HITS,
    build_presentation,
)

ROOT = Path(__file__).resolve().parent.parent.parent
DASHBOARD = ROOT / "m8_ui_devops" / "ui" / "standalone.html"

EICAR = (
    rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)


class EvidenceLabelTests(unittest.TestCase):
    """The three dynamic stage outcomes must map onto distinct labels."""

    def _doc(self, status, extra=None):
        dynamic = {"status": status}
        dynamic.update(extra or {})
        return {"analysis_id": "a", "dynamic": dynamic}

    def test_skipped_is_sandbox_not_configured(self):
        view = build_presentation(self._doc("skipped"))
        self.assertEqual(view["sandbox"]["label"], SANDBOX_NOT_CONFIGURED_LABEL)
        self.assertFalse(view["sandbox"]["observed"])

    def test_failed_is_sandbox_failed(self):
        view = build_presentation(self._doc("failed"))
        self.assertEqual(view["sandbox"]["label"], SANDBOX_FAILED_LABEL)
        self.assertFalse(view["sandbox"]["observed"])

    def test_done_is_observed_sandbox_telemetry(self):
        view = build_presentation(self._doc("done"))
        self.assertEqual(view["sandbox"]["label"], OBSERVED_SANDBOX_LABEL)
        self.assertTrue(view["sandbox"]["observed"])

    def test_unknown_status_is_not_claimed_as_observed(self):
        view = build_presentation(self._doc("running"))
        self.assertFalse(view["sandbox"]["observed"])
        self.assertNotEqual(view["sandbox"]["label"], OBSERVED_SANDBOX_LABEL)

    def test_telemetry_is_withheld_until_the_stage_is_done(self):
        for status in ("skipped", "failed", "running"):
            view = build_presentation(
                self._doc(status, {"process_tree": [{"pid": 4242, "name": "evil.exe"}]})
            )
            self.assertIsNone(
                view["sandbox"]["telemetry"],
                f"telemetry leaked for dynamic.status={status}",
            )
            self.assertEqual(view["iocs"]["beacons"], [])

    def test_observed_telemetry_is_surfaced_when_done(self):
        view = build_presentation(
            self._doc(
                "done",
                {
                    "process_tree": [{"pid": 4242, "name": "evil.exe"}],
                    "network_summary": {"dns_queries": 3},
                },
            )
        )
        self.assertTrue(view["sandbox"]["observed"])
        self.assertEqual(len(view["sandbox"]["telemetry"]["process_tree"]), 1)
        self.assertEqual(view["sandbox"]["telemetry"]["network_summary"]["dns_queries"], 3)

    def test_failed_sandbox_surfaces_the_operator_error(self):
        doc = self._doc("failed")
        doc["pipeline"] = {
            "errors": [{"stage": "dynamic", "code": "SANDBOX_FAILED", "message": "cape timed out"}]
        }
        view = build_presentation(doc)
        self.assertEqual(view["sandbox"]["error"], "cape timed out")

    def test_static_capabilities_are_labelled_as_static(self):
        view = build_presentation({"iocs": {"attack_techniques": [{"id": "T1055"}]}})
        self.assertEqual(view["static_evidence"]["label"], STATIC_EVIDENCE_LABEL)
        self.assertEqual(view["capabilities"]["techniques"], [{"id": "T1055"}])


class EngineCoverageTests(unittest.TestCase):
    """An engine that never ran must not be presented as having found nothing."""

    def test_absent_yara_field_is_reported_as_not_assessed(self):
        view = build_presentation({"static": {"status": "done", "file_class": "pe"}})

        self.assertIsNone(view["static_evidence"]["yara_matches"])
        self.assertEqual(view["static_evidence"]["yara_detail"], YARA_NOT_ASSESSED)

    def test_yara_run_with_no_hit_is_reported_as_an_empty_result(self):
        view = build_presentation({"static": {"status": "done", "yara_matches": []}})

        self.assertEqual(view["static_evidence"]["yara_matches"], [])
        self.assertEqual(view["static_evidence"]["yara_detail"], YARA_NO_HITS)

    def test_yara_hits_are_passed_through(self):
        view = build_presentation({"static": {"yara_matches": [{"rule": "Win32_Trojan_X"}]}})

        self.assertEqual(view["static_evidence"]["yara_matches"], [{"rule": "Win32_Trojan_X"}])
        self.assertEqual(view["static_evidence"]["yara_detail"], "")

    def test_absent_intel_field_is_reported_as_not_queried(self):
        view = build_presentation({"detections": {"status": "done", "items": []}})

        self.assertIsNone(view["capabilities"]["intel_hits"])
        self.assertEqual(view["capabilities"]["intel_detail"], INTEL_NOT_ASSESSED)

    def test_intel_queried_with_no_hit_is_reported_as_an_empty_result(self):
        view = build_presentation({"detections": {"status": "done", "intel_hits": []}})

        self.assertEqual(view["capabilities"]["intel_hits"], [])
        self.assertEqual(view["capabilities"]["intel_detail"], INTEL_NO_HITS)

    def test_pdf_report_distinguishes_not_assessed_from_no_hits(self):
        from m8_ui_devops.reporting.models import ReportData

        not_assessed = ReportData.from_doc({"static": {"status": "done"}})
        ran = ReportData.from_doc({"static": {"status": "done", "yara_matches": []}})

        self.assertIsNone(not_assessed.yara_matches)
        self.assertEqual(ran.yara_matches, [])


class DashboardContentTests(unittest.TestCase):
    """The served console must not carry hardcoded sample data."""

    def setUp(self):
        self.html = DASHBOARD.read_text(encoding="utf-8")

    def test_no_synthetic_fixtures_are_embedded(self):
        for marker in ("SYNTHETIC_TROJAN", "BENIGN_SAMPLE", "invoice_synthetic.exe"):
            self.assertNotIn(marker, self.html, f"{marker} is hardcoded in the dashboard")

    def test_no_fabricated_telemetry_defaults(self):
        for marker in ("192[.]0[.]2[.]10", "c2[.]example", "win10-x64"):
            self.assertNotIn(marker, self.html, f"{marker} is hardcoded in the dashboard")

    def test_labels_come_from_the_server(self):
        # The sandbox tab title must be driven by the server supplied label.
        self.assertIn("sandbox.label", self.html)
        self.assertNotIn(">Observed sandbox telemetry<", self.html)

    def test_the_upload_dialog_can_supply_an_archive_password(self):
        # The endpoint takes archive_password; a dialog that never sends it can only
        # ever read a ZIP with the server default, and the analyst gets a bare 400.
        self.assertIn('formData.append("archive_password"', self.html)

    def test_a_rejection_reason_is_shown_readably_and_above_the_dialog(self):
        self.assertIn("Upload rejected", self.html)
        self.assertNotIn("JSON.stringify(payload.detail)", self.html)
        # The modal backdrop is z-50; a notice without a higher layer is invisible.
        self.assertIn("toast-layer", self.html)
        self.assertIn(".toast-layer { z-index: 60; }", self.html)

    def test_engines_that_never_ran_are_not_labelled_as_empty_results(self):
        self.assertIn("yara_detail", self.html)
        self.assertIn("intel_detail", self.html)
        self.assertNotIn("No rule hits.", self.html)
        self.assertNotIn("No threat-intelligence lookup was performed", self.html)


class UploadRouteTests(unittest.TestCase):
    """The upload route must run the real pipeline and persist through M7."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        tmp = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

        self._old_vault = os.environ.get("VAULT_STORAGE_PATH")
        os.environ["VAULT_STORAGE_PATH"] = str(tmp / "vault")
        self.addCleanup(self._restore_vault_env)

        self.engine = create_engine(
            f"sqlite:///{(tmp / 'm8_test.db').as_posix()}",
            connect_args={"check_same_thread": False},
        )
        init_db(self.engine)
        self.addCleanup(self.engine.dispose)
        self.session_factory = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)

        app = create_dashboard_app()
        self.app = app
        self.addCleanup(app.dependency_overrides.clear)

        def override_get_db():
            db = self.session_factory()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = override_get_db
        self.client = TestClient(app)

        # The upload route requires a signed-in console operator; create the
        # bootstrap admin in the test database and establish a session cookie.
        os.environ["TRAC_BOOTSTRAP_ADMIN_PASSWORD"] = "wiring-test-admin-pass"
        self.addCleanup(self._pop_bootstrap_env)
        from m8_ui_devops.auth import ensure_bootstrap_admin

        with self.session_factory() as db:
            ensure_bootstrap_admin(db)
        login = self.client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "wiring-test-admin-pass"},
        )
        self.assertEqual(login.status_code, 200)

    def _pop_bootstrap_env(self):
        os.environ.pop("TRAC_BOOTSTRAP_ADMIN_PASSWORD", None)

    def _restore_vault_env(self):
        if self._old_vault is None:
            os.environ.pop("VAULT_STORAGE_PATH", None)
        else:
            os.environ["VAULT_STORAGE_PATH"] = self._old_vault

    def test_health_endpoint(self):
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["status"], "ok")

    def test_health_session_and_capacity_stay_available_during_long_analysis(self):
        from m7_core.services import pipeline_runner

        entered = threading.Event()
        release = threading.Event()
        real_pipeline = pipeline_runner.run_full_pipeline

        def slow_pipeline(**kwargs):
            entered.set()
            if not release.wait(10):
                raise TimeoutError("test did not release controlled analysis")
            return real_pipeline(**kwargs)

        self.app.state.sample_upload_slots = threading.BoundedSemaphore(1)
        with mock.patch.object(pipeline_runner, "run_full_pipeline", side_effect=slow_pipeline):
            with TestClient(self.app) as client:
                login = client.post(
                    "/api/auth/login",
                    json={"username": "admin", "password": "wiring-test-admin-pass"},
                )
                self.assertEqual(login.status_code, 200)

                with ThreadPoolExecutor(max_workers=4) as pool:
                    upload = pool.submit(
                        client.post,
                        "/api/samples/upload",
                        files={"file": ("eicar.txt", EICAR, "application/octet-stream")},
                    )
                    try:
                        self.assertTrue(entered.wait(5), "analysis did not reach the controlled wait")
                        health = pool.submit(client.get, "/api/health").result(timeout=3)
                        session = pool.submit(client.get, "/api/auth/me").result(timeout=3)
                        overload = pool.submit(
                            client.post,
                            "/api/samples/upload",
                            files={"file": ("second-eicar.txt", EICAR, "application/octet-stream")},
                        ).result(timeout=3)

                        self.assertEqual(health.status_code, 200)
                        self.assertEqual(session.status_code, 200)
                        self.assertTrue(session.json()["authenticated"])
                        self.assertEqual(overload.status_code, 503)
                    finally:
                        release.set()

                    completed = upload.result(timeout=20)

        self.assertEqual(completed.status_code, 200, completed.text)

    def test_cancelled_upload_finishes_pipeline_persists_and_cleans_buffer(self):
        from httpx import ASGITransport, AsyncClient
        from m1_ingestion import uploads
        from m7_core.services import pipeline_runner

        entered = threading.Event()
        release = threading.Event()
        real_pipeline = pipeline_runner.run_full_pipeline
        created_readers = []
        real_reader = uploads._SampleMultipartReader

        class TrackingReader(real_reader):
            def __init__(self):
                super().__init__()
                created_readers.append(self)

        def slow_pipeline(**kwargs):
            entered.set()
            if not release.wait(10):
                raise TimeoutError("test did not release controlled analysis")
            return real_pipeline(**kwargs)

        self.app.state.sample_upload_slots = threading.BoundedSemaphore(1)

        async def scenario():
            async with AsyncClient(
                transport=ASGITransport(app=self.app), base_url="http://trac.test"
            ) as client:
                login = await client.post(
                    "/api/auth/login",
                    json={"username": "admin", "password": "wiring-test-admin-pass"},
                )
                self.assertEqual(login.status_code, 200)
                upload = asyncio.create_task(
                    client.post(
                        "/api/samples/upload",
                        files={"file": ("eicar.txt", EICAR, "application/octet-stream")},
                    )
                )
                try:
                    self.assertTrue(
                        await asyncio.to_thread(entered.wait, 5),
                        "analysis did not reach the controlled wait",
                    )
                    upload.cancel()
                    await asyncio.sleep(0.05)
                    self.assertFalse(upload.done(), "cancellation released the request before worker completion")

                    overload = await client.post(
                        "/api/samples/upload",
                        files={"file": ("second-eicar.txt", EICAR, "application/octet-stream")},
                    )
                    self.assertEqual(overload.status_code, 503)
                finally:
                    release.set()

                with self.assertRaises(asyncio.CancelledError):
                    await asyncio.wait_for(upload, timeout=20)

                self.assertEqual(len(created_readers), 1)
                self.assertTrue(created_readers[0].data.closed)
                analyses = await client.get("/api/analyses")
                self.assertEqual(analyses.status_code, 200)
                self.assertEqual(len(analyses.json()), 1)

        try:
            with mock.patch.object(uploads, "_SampleMultipartReader", TrackingReader):
                with mock.patch.object(pipeline_runner, "run_full_pipeline", side_effect=slow_pipeline):
                    asyncio.run(scenario())
        finally:
            release.set()

        self.assertTrue(self.app.state.sample_upload_slots.acquire(blocking=False))
        self.app.state.sample_upload_slots.release()

    def test_pipeline_failure_closes_sample_buffer_and_releases_capacity(self):
        from m1_ingestion import uploads
        from m7_core.services import pipeline_runner

        created_readers = []
        real_reader = uploads._SampleMultipartReader

        class TrackingReader(real_reader):
            def __init__(self):
                super().__init__()
                created_readers.append(self)

        self.app.state.sample_upload_slots = threading.BoundedSemaphore(1)
        with mock.patch.object(uploads, "_SampleMultipartReader", TrackingReader):
            with mock.patch.object(pipeline_runner, "run_full_pipeline", side_effect=RuntimeError("controlled failure")):
                response = self._upload("eicar.txt", EICAR, "application/octet-stream")

        self.assertEqual(response.status_code, 500)
        self.assertEqual(len(created_readers), 1)
        self.assertTrue(created_readers[0].data.closed)
        self.assertTrue(self.app.state.sample_upload_slots.acquire(blocking=False))
        self.app.state.sample_upload_slots.release()

    def test_console_serves_the_standalone_view_not_the_stale_bundle(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.text, DASHBOARD.read_text(encoding="utf-8"))
        self.assertNotIn("simulated_internet", res.text)
        self.assertNotIn("run-0003", res.text)

    def test_upload_returns_the_real_pipeline_document(self):
        res = self.client.post(
            "/api/samples/upload",
            files={"file": ("eicar.txt", EICAR, "application/octet-stream")},
        )
        self.assertEqual(res.status_code, 200, res.text)
        payload = res.json()

        document = payload["document"]
        for section in (
            "contract_version",
            "analysis_id",
            "sample",
            "static",
            "dynamic",
            "iocs",
            "detections",
            "score",
            "verdict",
            "response_actions",
            "pipeline",
        ):
            self.assertIn(section, document)

        # The hashes must be the real ones of the uploaded bytes.
        import hashlib

        self.assertEqual(
            document["sample"]["sha256"], hashlib.sha256(EICAR).hexdigest()
        )
        self.assertEqual(document["sample"]["md5"], hashlib.md5(EICAR).hexdigest())

        presentation = payload["presentation"]
        self.assertEqual(presentation["static_evidence"]["label"], STATIC_EVIDENCE_LABEL)
        self.assertEqual(
            presentation["static_evidence"]["sample"]["sha256"],
            document["sample"]["sha256"],
        )

        from contract.tools.validate import validate_document

        self.assertEqual(validate_document(document), [])

    def test_upload_reports_the_sandbox_status_truthfully(self):
        res = self.client.post(
            "/api/samples/upload",
            files={"file": ("eicar.txt", EICAR, "application/octet-stream")},
        )
        self.assertEqual(res.status_code, 200, res.text)
        sandbox = res.json()["presentation"]["sandbox"]

        self.assertEqual(sandbox["status"], document_status(res.json()))
        self.assertFalse(sandbox["observed"])
        self.assertIsNone(sandbox["telemetry"])
        self.assertIn(sandbox["label"], (SANDBOX_NOT_CONFIGURED_LABEL, SANDBOX_FAILED_LABEL))

    def test_upload_persists_the_analysis_through_m7(self):
        res = self.client.post(
            "/api/samples/upload",
            files={"file": ("eicar.txt", EICAR, "application/octet-stream")},
        )
        self.assertEqual(res.status_code, 200, res.text)
        analysis_id = res.json()["document"]["analysis_id"]

        listing = self.client.get("/api/analyses")
        self.assertEqual(listing.status_code, 200)
        self.assertIn(analysis_id, [row["analysis_id"] for row in listing.json()])

        view = self.client.get(f"/api/analyses/{analysis_id}/view")
        self.assertEqual(view.status_code, 200)
        stored = view.json()["document"]
        self.assertEqual(stored["analysis_id"], analysis_id)
        self.assertEqual(stored["sample"]["sha256"], res.json()["document"]["sample"]["sha256"])
        # The console runs M1-M6; M8 report generation is a separate request, so the
        # stored analysis must not claim a finished report.
        self.assertEqual(stored["pipeline"]["status"], "report")
        self.assertEqual(stored["pipeline"]["stages"]["report"], "pending")

    def test_response_actions_stay_dry_run_proposals(self):
        res = self.client.post(
            "/api/samples/upload",
            files={"file": ("eicar.txt", EICAR, "application/octet-stream")},
        )
        self.assertEqual(res.status_code, 200, res.text)
        actions = res.json()["document"]["response_actions"]
        for action in actions:
            self.assertEqual(action["mode"], "dry_run")
            self.assertEqual(action["status"], "proposed")
            self.assertFalse(action["approval"]["required"])

    def test_password_protected_zip_is_unpacked_in_memory(self):
        import pyzipper

        buffer = io.BytesIO()
        with pyzipper.AESZipFile(
            buffer, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
        ) as zf:
            zf.setpassword(b"infected")
            zf.writestr("payload.exe", EICAR)

        res = self.client.post(
            "/api/samples/upload",
            files={"file": ("sample.zip", buffer.getvalue(), "application/zip")},
        )
        self.assertEqual(res.status_code, 200, res.text)
        document = res.json()["document"]
        self.assertEqual(document["sample"]["original_name"], "payload.exe")
        import hashlib

        self.assertEqual(
            document["sample"]["sha256"], hashlib.sha256(EICAR).hexdigest()
        )

    @staticmethod
    def _aes_zip(password, name="payload.exe"):
        import pyzipper

        buffer = io.BytesIO()
        with pyzipper.AESZipFile(
            buffer, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
        ) as zf:
            zf.setpassword(password.encode())
            zf.writestr(name, EICAR)
        return buffer.getvalue()

    def test_an_archive_password_from_the_request_unlocks_a_non_default_zip(self):
        # The server default is MalwareBazaar's word. A source that uses another one
        # stays analysable as long as the analyst can supply it with the submission.
        import hashlib

        archive = self._aes_zip("victim")

        rejected = self._upload("sample.zip", archive)
        self.assertEqual(rejected.status_code, 400, rejected.text)
        self.assertIn("ARCHIVE_UNREADABLE", rejected.json()["detail"])
        self.assertEqual(self.client.get("/api/analyses").json(), [])

        accepted = self._upload("sample.zip", archive, data={"archive_password": "victim"})
        self.assertEqual(accepted.status_code, 200, accepted.text)
        document = accepted.json()["document"]
        self.assertEqual(document["sample"]["original_name"], "payload.exe")
        self.assertEqual(document["sample"]["sha256"], hashlib.sha256(EICAR).hexdigest())

    def test_the_supplied_password_is_not_echoed_back(self):
        res = self._upload("sample.zip", self._aes_zip("secret-word"),
                           data={"archive_password": "wrong-word"})
        self.assertEqual(res.status_code, 400, res.text)
        self.assertNotIn("secret-word", res.json()["detail"])
        self.assertNotIn("wrong-word", res.json()["detail"])

    def test_a_real_pe_shows_parsed_sections_and_imports(self):
        from m7_core.tests.benign_pe import build_benign_pe, expected_imports

        res = self._upload("pe_fixture.exe", build_benign_pe(), "application/octet-stream")
        self.assertEqual(res.status_code, 200, res.text)
        payload = res.json()
        evidence = payload["presentation"]["static_evidence"]
        sandbox = payload["presentation"]["sandbox"]

        self.assertEqual(payload["document"]["sample"]["file_type"], "pe")
        self.assertEqual(evidence["file_class"], "pe")
        self.assertEqual([s["name"] for s in evidence["pe"]["sections"]], [".text", ".rdata"])
        self.assertEqual(sorted(evidence["pe"]["imports"]), sorted(expected_imports()))
        self.assertEqual(len(evidence["pe"]["imphash"]), 32)
        self.assertFalse(sandbox["observed"])
        self.assertIsNone(sandbox["telemetry"])
        self.assertNotEqual(sandbox["label"], OBSERVED_SANDBOX_LABEL)

    @staticmethod
    def _zip(entries):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as zf:
            for name, data in entries.items():
                zf.writestr(name, data)
        return buffer.getvalue()

    def _upload(self, filename, payload, content_type="application/zip", data=None):
        return self.client.post(
            "/api/samples/upload",
            files={"file": (filename, payload, content_type)},
            data=data or {},
        )

    def test_unsafe_member_name_is_rejected_without_analysis(self):
        res = self._upload("sample.zip", self._zip({"../evil.exe": EICAR}))
        self.assertEqual(res.status_code, 400, res.text)
        self.assertIn("ARCHIVE_UNSAFE_NAME", res.json()["detail"])
        self.assertEqual(self.client.get("/api/analyses").json(), [])

    def test_ambiguous_executable_candidates_are_rejected(self):
        res = self._upload("sample.zip", self._zip({"drop.exe": EICAR, "helper.dll": EICAR}))
        self.assertEqual(res.status_code, 400, res.text)
        self.assertIn("ARCHIVE_AMBIGUOUS", res.json()["detail"])

    def test_empty_archive_is_rejected(self):
        buffer = io.BytesIO()
        zipfile.ZipFile(buffer, "w").close()
        res = self._upload("sample.zip", buffer.getvalue())
        self.assertEqual(res.status_code, 400, res.text)
        self.assertIn("ARCHIVE_EMPTY", res.json()["detail"])

    def test_extracted_payload_over_the_cap_is_rejected_with_413(self):
        archive = self._zip({"payload.exe": b"x" * 4096})
        with mock.patch.object(pipeline_runner, "MAX_FILE_SIZE", 16):
            res = self._upload("sample.zip", archive)
        self.assertEqual(res.status_code, 413, res.text)
        self.assertIn("PAYLOAD_TOO_LARGE", res.json()["detail"])

    def test_empty_upload_is_rejected(self):
        res = self.client.post(
            "/api/samples/upload",
            files={"file": ("empty.bin", b"", "application/octet-stream")},
        )
        self.assertEqual(res.status_code, 422)

    def test_missing_analysis_returns_404(self):
        res = self.client.get("/api/analyses/00000000-0000-4000-8000-000000000000/view")
        self.assertEqual(res.status_code, 404)


def document_status(payload):
    return payload["document"]["dynamic"]["status"]


class SandboxFailurePathTests(unittest.TestCase):
    """A configured but unreachable sandbox must fail loudly, not silently."""

    def setUp(self):
        self._old_cape_url = os.environ.get("TRAC_CAPE_URL")
        self._old_cape_token = os.environ.get("TRAC_CAPE_TOKEN")
        os.environ["TRAC_CAPE_URL"] = "http://127.0.0.1:1/"
        os.environ.pop("TRAC_CAPE_TOKEN", None)
        self.addCleanup(self._restore_cape_env)

        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        tmp = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

        self._old_vault = os.environ.get("VAULT_STORAGE_PATH")
        os.environ["VAULT_STORAGE_PATH"] = str(tmp / "vault")
        self.addCleanup(self._restore_vault_env)

        self.engine = create_engine(
            f"sqlite:///{(tmp / 'm8_fail.db').as_posix()}",
            connect_args={"check_same_thread": False},
        )
        init_db(self.engine)
        self.addCleanup(self.engine.dispose)
        self.session_factory = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)

    def _restore_cape_env(self):
        if self._old_cape_url is None:
            os.environ.pop("TRAC_CAPE_URL", None)
        else:
            os.environ["TRAC_CAPE_URL"] = self._old_cape_url
        if self._old_cape_token is None:
            os.environ.pop("TRAC_CAPE_TOKEN", None)
        else:
            os.environ["TRAC_CAPE_TOKEN"] = self._old_cape_token

    def _restore_vault_env(self):
        if self._old_vault is None:
            os.environ.pop("VAULT_STORAGE_PATH", None)
        else:
            os.environ["VAULT_STORAGE_PATH"] = self._old_vault

    def test_failed_sandbox_is_recorded_and_labelled(self):
        from m7_core.services.pipeline_runner import run_full_pipeline

        document = run_full_pipeline(raw_bytes=EICAR, original_filename="eicar.bin")

        self.assertEqual(document["dynamic"]["status"], "failed")
        self.assertNotIn("_error", document["dynamic"])
        self.assertNotIn("_static_capabilities", document["dynamic"])

        errors = document["pipeline"]["errors"]
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0]["stage"], "dynamic")
        self.assertEqual(errors[0]["code"], "SANDBOX_FAILED")
        self.assertTrue(errors[0]["message"])

        view = build_presentation(document)
        self.assertEqual(view["sandbox"]["label"], SANDBOX_FAILED_LABEL)
        self.assertFalse(view["sandbox"]["observed"])
        self.assertIsNone(view["sandbox"]["telemetry"])
        self.assertEqual(view["sandbox"]["error"], errors[0]["message"])

    def test_failed_sandbox_error_does_not_leak_credentials(self):
        from m7_core.services.pipeline_runner import run_full_pipeline

        os.environ["TRAC_CAPE_URL"] = "http://operator:hunter2@127.0.0.1:1/"
        document = run_full_pipeline(raw_bytes=EICAR, original_filename="eicar.bin")
        message = document["pipeline"]["errors"][0]["message"]
        self.assertNotIn("hunter2", message)
        self.assertNotIn("operator:", message)

    def test_failed_sandbox_survives_the_m7_round_trip(self):
        from contract.tools.validate import validate_document
        from m7_core.services.analysis_service import AnalysisService
        from m7_core.services.pipeline_runner import run_full_pipeline

        document = run_full_pipeline(raw_bytes=EICAR, original_filename="eicar.bin")
        db = self.session_factory()
        try:
            service = AnalysisService(db)
            service.persist_pipeline_result(document)
            stored = service.get_analysis_document(document["analysis_id"])
        finally:
            db.close()

        self.assertEqual(stored["pipeline"]["status"], "failed")
        self.assertEqual(len(stored["pipeline"]["errors"]), 1)
        self.assertEqual(stored["pipeline"]["errors"][0]["stage"], "dynamic")
        self.assertEqual(stored["pipeline"]["errors"][0]["code"], "SANDBOX_FAILED")
        self.assertTrue(stored["pipeline"]["errors"][0]["message"])
        self.assertEqual(validate_document(stored), [])


if __name__ == "__main__":
    unittest.main()
