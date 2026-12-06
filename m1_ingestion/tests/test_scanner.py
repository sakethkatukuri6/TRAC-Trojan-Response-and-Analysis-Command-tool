"""First-pass scanning must not delegate plaintext to a disk-spooling CLI."""
import shutil
import subprocess
from unittest.mock import Mock

from m1_ingestion.scanner import EICAR_SIG, scan_sample


def test_installed_clamav_is_not_invoked_on_plaintext_sample(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: "clamscan-installed")
    external_process = Mock(side_effect=RuntimeError("External AV could spool plaintext"))
    monkeypatch.setattr(subprocess, "run", external_process)

    assert scan_sample(b"harmless-binary-data") == "not_run"
    # Launching this external process is the prohibited side effect: its stdin
    # implementation writes raw sample bytes to a temporary file.
    external_process.assert_not_called()


def test_exact_eicar_test_signature_is_checked_in_memory():
    assert scan_sample(EICAR_SIG) == "detected"


def test_eicar_name_alone_is_not_a_first_pass_signature_match():
    assert scan_sample(b"This text mentions EICAR but is not its test signature") == "not_run"
