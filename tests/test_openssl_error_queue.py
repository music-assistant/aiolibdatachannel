"""
Regression test for OpenSSL error-queue contamination.

libdatachannel's ``Certificate::FromString`` (used when a persistent
certificate is supplied via ``certificate_pem`` / ``key_pem``) parses PEM
with OpenSSL and leaves a benign ``PEM_R_NO_START_LINE`` entry on the
shared, per-thread OpenSSL error queue. Because the wheel links the same
libcrypto the host CPython uses for ``ssl``/``hashlib``, that stale entry
poisons the next OpenSSL operation on the calling thread — e.g. an
``asyncio`` TLS socket read raises ``[PEM: no start line]`` and the
connection is torn down. The binding must clear the queue after creating
the peer connection.
"""

from __future__ import annotations

import ctypes

import pytest

from aiolibdatachannel import PeerConnection, RTCConfiguration, _native


def _libcrypto() -> ctypes.CDLL:
    """
    The exact libcrypto the native extension links.

    ``CDLL(None)`` is unreliable here: on a host with more than one libcrypto
    loaded (e.g. macOS system LibreSSL alongside the OpenSSL the wheel uses)
    it may resolve ``ERR_*`` to a different library than the one
    libdatachannel contaminates. Re-opening the extension binds to its own.
    """
    lib = ctypes.CDLL(_native.__file__)
    lib.ERR_peek_error.restype = ctypes.c_ulong
    return lib


def _peek_error() -> int:
    """Return the top of the current thread's OpenSSL error queue (0 = empty)."""
    return int(_libcrypto().ERR_peek_error())


def _clear_error() -> None:
    _libcrypto().ERR_clear_error()


@pytest.fixture
def cert_pems() -> tuple[str, str]:
    """A throwaway ECDSA P-256 cert/key as PEM strings, generated via openssl."""
    import subprocess
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as d:
        key_path, cert_path = Path(d) / "k.pem", Path(d) / "c.pem"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:P-256",
                "-keyout", str(key_path), "-out", str(cert_path),
                "-days", "3650", "-nodes", "-subj", "/CN=test",
            ],
            check=True,
            capture_output=True,
        )
        return cert_path.read_text(), key_path.read_text()


@pytest.mark.native
async def test_cert_pem_leaves_openssl_error_queue_clean(cert_pems: tuple[str, str]) -> None:
    """Creating a persistent-certificate PeerConnection must not dirty the OpenSSL error queue."""
    cert_pem, key_pem = cert_pems
    _clear_error()
    assert _peek_error() == 0, "precondition: error queue should start empty"

    # Peek synchronously right after construction, before any await: the
    # certificate is parsed in the PeerConnection constructor on this
    # (event-loop) thread, and the residue must be gone by the time control
    # returns to the caller.
    pc = PeerConnection(RTCConfiguration(certificate_pem=cert_pem, key_pem=key_pem))
    err = _peek_error()
    await pc.aclose()

    assert err == 0, (
        "OpenSSL error queue contaminated after cert-PEM PeerConnection "
        "(libdatachannel FromString residue not cleared)"
    )
