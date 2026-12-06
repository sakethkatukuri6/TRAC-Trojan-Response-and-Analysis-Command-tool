"""Disposable console for browser tests; never uses the operator database or vault."""
import json
import os
from pathlib import Path
import secrets
import socket
import sys
import tempfile
import threading
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))


def main():
    with tempfile.TemporaryDirectory(prefix="trac-console-browser-") as directory:
        data = Path(directory)
        # Set these before importing TRAC: database and signing configuration is
        # evaluated on import. Test sessions must never reach an operator store.
        os.environ.update({
            "DATABASE_URL": f"sqlite:///{(data / 'browser.db').as_posix()}",
            "VAULT_STORAGE_PATH": str(data / "vault"),
            "TRAC_REPORTS_DIR": str(data / "reports"),
            "TRAC_BOOTSTRAP_ADMIN_PASSWORD": "temporary-console-browser-password",
            "USER_SECRET": secrets.token_hex(32),
            "MODULE_SECRET": secrets.token_hex(32),
            "NO_PROXY": "localhost,127.0.0.1",
        })
        for name in ("TRAC_CAPE_URL", "TRAC_CAPE_TOKEN", "VAULT_ENCRYPTION_KEY"):
            os.environ.pop(name, None)
        from m7_core.database import SessionLocal, init_db
        from m7_core.services.analysis_service import AnalysisService
        from m7_core.services.pipeline_runner import run_full_pipeline
        from m7_core.tests.benign_pe import build_benign_pe
        from m8_ui_devops.auth import ensure_bootstrap_admin
        from m8_ui_devops.cli import create_dashboard_app
        import uvicorn

        init_db()
        with SessionLocal() as db:
            ensure_bootstrap_admin(db)
            document = run_full_pipeline(build_benign_pe(), "session_qa.exe")
            AnalysisService(db).persist_pipeline_result(document)

        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(128)
            port = listener.getsockname()[1]
            server = uvicorn.Server(uvicorn.Config(
                create_dashboard_app(port=port), host="127.0.0.1", port=port, log_level="warning",
            ))

            def stop_on_input():
                sys.stdin.readline()
                server.should_exit = True

            threading.Thread(target=stop_on_input, daemon=True).start()
            print(json.dumps({"url": f"http://127.0.0.1:{port}"}), flush=True)
            # Automatic form parsing must not quietly return on a future route
            # refactor. A browser upload must work with spooling forbidden.
            with patch("starlette.formparsers.SpooledTemporaryFile", side_effect=AssertionError("Plaintext upload spooling is forbidden")):
                server.run(sockets=[listener])


if __name__ == "__main__":
    main()
