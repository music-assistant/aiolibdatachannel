"""Persistent DTLS certificate passed as PEM text.

The self-signed cert/key below were generated once, offline, via::

    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \\
        -keyout k.pem -out c.pem -days 3650 -nodes -subj /CN=test

and are inlined here as constants — no filesystem or subprocess access at
test time.
"""

from __future__ import annotations

import ctypes
import hashlib
import re
import ssl

import pytest

from aiolibdatachannel import PeerConnection, RTCConfiguration, RTCError, _native

# Real libdatachannel behaviour required (DTLS certificate handling).
pytestmark = pytest.mark.native

CERTIFICATE_PEM = """-----BEGIN CERTIFICATE-----
MIIBczCCARmgAwIBAgIUfYZjY9BYqDZ8nqQRz0B7MK5uWOowCgYIKoZIzj0EAwIw
DzENMAsGA1UEAwwEdGVzdDAeFw0yNjA3MjAxMDE4NDhaFw0zNjA3MTcxMDE4NDha
MA8xDTALBgNVBAMMBHRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQKGqFu
D1fo+wOe05xJR0obV4OGwSyNLMxoZ/7+NRd9muuTLc7ehRz/pSPolo6lE9tSkA53
WedOsKbzHsVp41R6o1MwUTAdBgNVHQ4EFgQUQ88UCGqXq0zOdRGzLsDYLAylJDkw
HwYDVR0jBBgwFoAUQ88UCGqXq0zOdRGzLsDYLAylJDkwDwYDVR0TAQH/BAUwAwEB
/zAKBggqhkjOPQQDAgNIADBFAiEAyJp/lq/js0Ctp1kcQvv51jqFooaRL9QCtMKp
dnpactMCIDZtG1MYVaOjG0TQJ/Fnko+krF95C11T456J/zYRKepk
-----END CERTIFICATE-----
"""

KEY_PEM = """-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgnnh/v2Tp4+6pu+O3
fD8olWgqGTD68ME7XoRPGBK1CMqhRANCAAQKGqFuD1fo+wOe05xJR0obV4OGwSyN
LMxoZ/7+NRd9muuTLc7ehRz/pSPolo6lE9tSkA53WedOsKbzHsVp41R6
-----END PRIVATE KEY-----
"""

_FINGERPRINT_RE = re.compile(r"a=fingerprint:sha-256 ([0-9A-F:]+)")


def _expected_fingerprint(pem: str) -> str:
    """SHA-256 of the certificate DER, in SDP notation."""

    digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


async def _offer_fingerprint(config: RTCConfiguration) -> str:
    async with PeerConnection(config) as pc:
        await pc.create_data_channel("probe")
        offer = await pc.create_offer()
        match = _FINGERPRINT_RE.search(offer.sdp)
        assert match, f"no fingerprint found in offer SDP:\n{offer.sdp}"
        return match.group(1)


def _libcrypto() -> ctypes.CDLL:
    """The libcrypto the extension links, which need not be the one ``ssl`` uses."""

    lib = ctypes.CDLL(_native.__file__)
    if not hasattr(lib, "ERR_peek_error"):
        pytest.skip("extension not built against OpenSSL")
    lib.ERR_peek_error.restype = ctypes.c_ulong
    return lib


@pytest.mark.asyncio
async def test_persistent_certificate_yields_stable_fingerprint() -> None:
    config = RTCConfiguration(certificate_pem=CERTIFICATE_PEM, key_pem=KEY_PEM)
    fingerprint_a = await _offer_fingerprint(config)
    fingerprint_b = await _offer_fingerprint(config)
    assert fingerprint_a == fingerprint_b == _expected_fingerprint(CERTIFICATE_PEM)


@pytest.mark.asyncio
async def test_default_configuration_yields_different_fingerprint() -> None:
    persistent_fingerprint = await _offer_fingerprint(
        RTCConfiguration(certificate_pem=CERTIFICATE_PEM, key_pem=KEY_PEM)
    )
    default_fingerprint = await _offer_fingerprint(RTCConfiguration())
    assert default_fingerprint != persistent_fingerprint


@pytest.mark.asyncio
async def test_certificate_leaves_openssl_error_queue_clean() -> None:
    """A stale entry on the thread's error queue would fail the next ``ssl`` call."""

    libcrypto = _libcrypto()
    libcrypto.ERR_clear_error()
    # The certificate is parsed in the constructor, on this thread: peek
    # before the first await.
    pc = PeerConnection(RTCConfiguration(certificate_pem=CERTIFICATE_PEM, key_pem=KEY_PEM))
    error = libcrypto.ERR_peek_error()
    await pc.aclose()
    assert error == 0


@pytest.mark.asyncio
async def test_invalid_certificate_leaves_openssl_error_queue_clean() -> None:
    libcrypto = _libcrypto()
    libcrypto.ERR_clear_error()
    with pytest.raises(RTCError):
        PeerConnection(
            RTCConfiguration(
                certificate_pem="-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n",
                key_pem=KEY_PEM,
            )
        )
    assert libcrypto.ERR_peek_error() == 0
