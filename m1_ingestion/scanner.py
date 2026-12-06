"""Memory-only first-pass EICAR test-signature check for M1.

Do not launch clamscan on the host, even with stdin: its scanstdin()
implementation copies the input to a temporary file. It cannot satisfy TRAC's
no-plaintext-temp-file policy. M2 still performs real PE/YARA analysis.
The contract's clamav_result field is `not_run` for other input; never `clean`.
"""
from __future__ import annotations

EICAR_SIG = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def scan_sample(data: bytes) -> str:
    """Check the real EICAR test signature without files or subprocesses."""
    if EICAR_SIG in data:
        return "detected"

    return "not_run"

