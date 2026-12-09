"""M8 UI, Reporting & DevOps CLI.

Usage:
  python -m m8_ui_devops.cli --analysis-id <uuid> --out-pdf <path>
  python -m m8_ui_devops.cli --input <analysis.json> --out-pdf <path>
  python -m m8_ui_devops.cli --serve-ui --port 8088
"""
import argparse
import asyncio
import json
import os
from pathlib import Path
import sys
import webbrowser

from m1_ingestion.vault import MAX_FILE_SIZE
from m1_ingestion.admission import configure_upload_admission
from m1_ingestion.uploads import SampleUpload, receive_sample_upload, sample_upload_openapi
from m7_core.contract.loader import get_platform_version
from m7_core.services.analysis_service import load_stored_document
from m8_ui_devops.evidence import build_presentation
from m8_ui_devops.reporting.models import ReportData
from m8_ui_devops.reporting.pdf_report import generate_pdf_report
from m8_ui_devops.reporting.html_report import generate_html_report
from m8_ui_devops.reporting.worker import DEFAULT_REPORTS_DIR, create_report_done_event, ReportWorker

# The console's bind address, overridable per deployment. --host/--port still win on
# the command line; these exist so run.bat and a service manager can configure the
# same console without editing source.
DEFAULT_UI_HOST = os.getenv("TRAC_UI_HOST", "127.0.0.1")
DEFAULT_UI_PORT = int(os.getenv("TRAC_UI_PORT", "8088"))


async def _run_pipeline_in_worker(pipeline, **kwargs):
    """Run CPU/blocking analysis without stopping M8's event loop.

    Cancelling an HTTP request cannot stop a Python worker thread. Wait for the
    worker to finish and return its result so the caller can persist it through
    M7 before propagating the cancellation. This also keeps the upload
    dependency's admission reservation and in-memory sample alive until the
    worker no longer needs them.
    """
    worker = asyncio.create_task(asyncio.to_thread(pipeline, **kwargs))
    try:
        return await asyncio.shield(worker), False
    except asyncio.CancelledError:
        # shield protects the worker from cancellation; repeated disconnect or
        # shutdown cancellation requests must not release upload custody early.
        while True:
            try:
                return await asyncio.shield(worker), True
            except asyncio.CancelledError:
                continue


def find_available_port(host: str, preferred_port: int) -> int:
    """Find a port that can be bound, falling back if preferred_port is forbidden or busy."""
    import socket
    candidates = [preferred_port, 8088, 8081, 8090, 8501, 3000, 5000]
    for p in candidates:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind((host, p))
                return p
        except OSError:
            continue
    for p in range(8081, 8200):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind((host, p))
                return p
        except OSError:
            continue
    return preferred_port


def _allowed_origins(host: str, port: int) -> list:
    """Origins permitted to call the console's API.

    The console is served by this process, so its own origin is enough. Anything else
    has to be declared by the operator instead of defaulting to a wildcard.
    """
    configured = os.getenv("TRAC_UI_ALLOWED_ORIGINS", "").strip()
    if configured:
        return [origin.strip() for origin in configured.split(",") if origin.strip()]
    bind = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    return [f"http://{bind}:{port}"]


def create_dashboard_app(host: str = DEFAULT_UI_HOST, port: int = DEFAULT_UI_PORT):
    """Build the M8 command console FastAPI application.

    The console is a presentation layer over M7: samples are analysed by the
    pipeline and the finished document is persisted by M7, which owns
    pipeline and database state. M8 never writes analysis state itself.
    """
    from fastapi import Depends, FastAPI, HTTPException, Request, Response
    from fastapi.middleware.cors import CORSMiddleware
    from sqlalchemy.orm import Session

    from m7_core.api.auth import create_user_token
    from m7_core.api.schemas import LoginRequest
    from m7_core.database import get_db
    from m7_core.metrics import install_metrics_middleware, metrics_endpoint
    from m7_core.services.analysis_service import AnalysisService
    from m8_ui_devops.auth import (
        COOKIE_MAX_AGE_SECONDS,
        COOKIE_NAME,
        authenticate_user,
        ensure_bootstrap_admin,
        get_console_user,
        require_console_user,
    )
    from m7_core.services.pipeline_runner import (
        DEFAULT_ARCHIVE_PASSWORD,
        ArchiveRejected,
    )
    from m7_core.services import pipeline_runner
    from m7_core.services.section_service import SectionStateConflictError

    app = FastAPI(title="TRAC Security Command Platform (M8)", version=get_platform_version())
    configure_upload_admission(app)

    # The console is served by this same process, so it is same-origin and needs no
    # credentialed cross-origin access. `allow_origins=["*"]` with
    # `allow_credentials=True` is both rejected by browsers and, if honoured, would let
    # any page replay this analyst's bearer token, so the allowed origins are explicit.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_allowed_origins(host, port),
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    install_metrics_middleware(app, service="m8-ui")
    app.add_api_route("/metrics", metrics_endpoint, methods=["GET"], include_in_schema=False)

    @app.middleware("http")
    async def prevent_private_response_caching(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith(("/api/analyses", "/api/reports/", "/api/auth/")) or request.url.path == "/api/health/sandbox":
            response.headers["Cache-Control"] = "no-store"
        return response

    console_access = Depends(require_console_user())

    def load_document(analysis_id: str, db: Session):
        doc = AnalysisService(db).get_analysis_document(analysis_id)
        if not doc:
            raise HTTPException(status_code=404, detail="Analysis not found")
        return doc

    @app.get("/api/health")
    def health_check():
        return {"status": "ok", "module": "M8_UI_DEVOPS", "version": get_platform_version()}

    @app.get("/api/health/sandbox", summary="CAPEv2 sandbox health and queue status", dependencies=[console_access])
    def sandbox_health_check():
        from m3_dynamic.inference_engine import check_cape_health
        return check_cape_health()

    @app.get("/api/analyses", summary="List analyses persisted by M7", dependencies=[console_access])
    def list_analyses(db: Session = Depends(get_db)):
        return AnalysisService(db).list_analyses(limit=100)

    @app.get("/api/analyses/{analysis_id}/view", summary="Contract document with evidence labels", dependencies=[console_access])
    def get_analysis_view(analysis_id: str, db: Session = Depends(get_db)):
        doc = load_document(analysis_id, db)
        return {"document": doc, "presentation": build_presentation(doc)}

    @app.post("/api/auth/login", summary="Console operator login")
    def console_login(req: LoginRequest, response: Response, db: Session = Depends(get_db)):
        user = authenticate_user(db, req.username, req.password)
        if not user:
            raise HTTPException(status_code=401, detail="Incorrect username or password")
        token = create_user_token(user["username"], user["role"])
        response.set_cookie(
            COOKIE_NAME,
            token,
            httponly=True,
            samesite="lax",
            max_age=COOKIE_MAX_AGE_SECONDS,
            path="/",
        )
        return {"username": user["username"], "role": user["role"]}

    @app.post("/api/auth/logout", summary="Clear the console session")
    def console_logout(response: Response):
        response.delete_cookie(COOKIE_NAME, path="/")
        return {"ok": True}

    @app.get("/api/auth/me", summary="Current console session")
    def console_me(request: Request):
        user = get_console_user(request)
        if not user:
            return {"authenticated": False}
        return {"authenticated": True, "username": user.get("username"), "role": user.get("role")}

    @app.post("/api/samples/upload", summary="Analyse an uploaded sample", openapi_extra=sample_upload_openapi())
    async def upload_sample_endpoint(
        operator: dict = Depends(require_console_user()),
        upload: SampleUpload = Depends(receive_sample_upload),
        db: Session = Depends(get_db),
    ):
        try:
            document, cancellation_requested = await _run_pipeline_in_worker(
                pipeline_runner.run_full_pipeline,
                raw_bytes=upload.data.getvalue(),
                original_filename=upload.filename,
                archive_password=upload.archive_password or DEFAULT_ARCHIVE_PASSWORD,
            )
        except ArchiveRejected as exc:
            status_code = 413 if exc.code == "PAYLOAD_TOO_LARGE" else 400
            raise HTTPException(status_code=status_code, detail=f"{exc.code}: {exc.message}")
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Pipeline execution failed: {exc}")

        try:
            AnalysisService(db).persist_pipeline_result(document)
        except SectionStateConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"M7 could not persist the analysis: {exc}")

        if cancellation_requested:
            # The client may have disconnected, but the completed pipeline result
            # is now durably recorded by M7 and the upload dependency can clean up.
            raise asyncio.CancelledError()

        return {"document": document, "presentation": build_presentation(document)}

    @app.get("/api/reports/{analysis_id}/pdf", dependencies=[console_access])
    def get_report_pdf(analysis_id: str, db: Session = Depends(get_db)):
        doc = load_document(analysis_id, db)
        out_path = Path(DEFAULT_REPORTS_DIR) / f"{analysis_id}.pdf"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        generate_pdf_report(doc, out_path)
        return Response(content=out_path.read_bytes(), media_type="application/pdf")

    @app.get("/api/reports/{analysis_id}/html", dependencies=[console_access])
    def get_report_html(analysis_id: str, db: Session = Depends(get_db)):
        doc = load_document(analysis_id, db)
        html = generate_html_report(doc)
        return Response(content=html, media_type="text/html")

    # The console and static documentation assets are located in ui/
    ui_dir = Path(__file__).resolve().parent / "ui"
    standalone_html = ui_dir / "standalone.html"
    privacy_html = ui_dir / "privacy.html"
    terms_html = ui_dir / "terms.html"
    favicon_svg = ui_dir / "favicon.svg"
    manifest_json = ui_dir / "manifest.json"
    vendor_dir = ui_dir / "vendor"

    if vendor_dir.exists():
        from fastapi.staticfiles import StaticFiles
        app.mount("/vendor", StaticFiles(directory=str(vendor_dir)), name="vendor")

    @app.get("/favicon.ico", include_in_schema=False)
    @app.get("/favicon.svg", include_in_schema=False)
    def serve_favicon():
        if favicon_svg.exists():
            return Response(content=favicon_svg.read_bytes(), media_type="image/svg+xml")
        return Response(status_code=404)

    @app.get("/manifest.json", include_in_schema=False)
    def serve_manifest():
        if manifest_json.exists():
            return Response(content=manifest_json.read_bytes(), media_type="application/json")
        return Response(status_code=404)

    @app.get("/privacy", summary="Data privacy and sample telemetry policy")
    def serve_privacy():
        if privacy_html.exists():
            return Response(content=privacy_html.read_text(encoding="utf-8"), media_type="text/html")
        return Response(content="<h1>Privacy Policy</h1><p>Privacy policy documentation is being prepared.</p>", media_type="text/html")

    @app.get("/terms", summary="Terms of service and acceptable use policy")
    def serve_terms():
        if terms_html.exists():
            return Response(content=terms_html.read_text(encoding="utf-8"), media_type="text/html")
        return Response(content="<h1>Terms of Service</h1><p>Terms of service documentation is being prepared.</p>", media_type="text/html")

    if standalone_html.exists():
        @app.get("/")
        def serve_index():
            return Response(content=standalone_html.read_text(encoding="utf-8"), media_type="text/html")
    else:
        @app.get("/")
        def serve_fallback():
            return {"message": "TRAC M8 UI server running.", "console": "ui/standalone.html is missing"}

    return app


def serve_dashboard(host: str = DEFAULT_UI_HOST, port: int = DEFAULT_UI_PORT, open_browser: bool = False):
    """Serve the web UI using FastAPI / uvicorn."""
    import uvicorn
    from m7_core.database import SessionLocal, init_db
    from m8_ui_devops.auth import ensure_bootstrap_admin

    init_db()
    with SessionLocal() as bootstrap_db:
        ensure_bootstrap_admin(bootstrap_db)

    actual_port = find_available_port(host, port)
    if actual_port != port:
        print(f"[!] Notice: Port {port} is unavailable or restricted by Windows access permissions.")
        print(f"[*] Automatically falling back to available port {actual_port}.")
        port = actual_port

    app = create_dashboard_app(host=host, port=port)

    print(f"\n[+] TRAC Threat Response Command Center running on http://{host}:{port}")
    if open_browser:
        webbrowser.open(f"http://{host}:{port}")
    uvicorn.run(app, host=host, port=port, log_level="info")


def main():
    parser = argparse.ArgumentParser(description="M8 UI, Reporting & DevOps CLI")
    parser.add_argument("--analysis-id", required=False, default=None, help="Analysis UUID recorded by M7")
    parser.add_argument("--out", required=False, default=None, help="Output path (PDF, HTML, or report info)")
    parser.add_argument("--out-pdf", required=False, default=None, help="Output PDF path")
    parser.add_argument("--out-html", required=False, default=None, help="Output HTML path")
    parser.add_argument("--event", required=False, default=None, help="Output event path")
    parser.add_argument("--input", required=False, default=None, help="Input analysis JSON document")
    parser.add_argument("--serve-ui", action="store_true", help="Launch the local SOC analyst web UI")
    parser.add_argument("--host", default=DEFAULT_UI_HOST, help="Host to bind for UI server")
    parser.add_argument("--port", type=int, default=DEFAULT_UI_PORT, help="Port to bind for UI server")
    parser.add_argument("--open-browser", action="store_true", help="Open browser on server launch")

    args = parser.parse_args()

    if args.serve_ui:
        serve_dashboard(host=args.host, port=args.port, open_browser=args.open_browser)
        return 0

    # CLI Report Generation Mode
    if bool(args.analysis_id) == bool(args.input):
        print(
            "[!] Give exactly one of --analysis-id (an analysis M7 persisted) or "
            "--input (an analysis document).",
            file=sys.stderr,
        )
        return 2

    try:
        if args.input:
            input_path = Path(args.input)
            if not input_path.exists():
                raise LookupError(f"Analysis document '{args.input}' does not exist.")
            doc = json.loads(input_path.read_text(encoding="utf-8"))
        else:
            doc = load_stored_document(args.analysis_id)
    except (LookupError, json.JSONDecodeError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1

    # Determine output destinations
    out_pdf = args.out_pdf
    out_html = args.out_html
    if args.out:
        if args.out.endswith(".pdf"):
            out_pdf = args.out
        elif args.out.endswith(".html"):
            out_html = args.out

    worker = ReportWorker()
    try:
        event = worker.process_analysis(doc, out_pdf=out_pdf, out_html=out_html)
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1

    # Save event
    event_path = Path(args.event) if args.event else Path("m8_ui_devops/contract_events/report_done.json")
    event_path.parent.mkdir(parents=True, exist_ok=True)
    with open(event_path, "w", encoding="utf-8") as f:
        json.dump(event, f, indent=2)

    print(f"[+] M8 report processing complete.")
    if out_pdf:
        print(f"    PDF Report:  {out_pdf}")
    if out_html:
        print(f"    HTML Report: {out_html}")
    print(f"    Event:       {event_path}")
    if event.get("type") == "report.done":
        print(f"    Report Vault ID: {event['payload']['report_vault_id']}")
    else:
        print(f"    Status:      {event.get('type')} ({event.get('payload', {}).get('code')})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
