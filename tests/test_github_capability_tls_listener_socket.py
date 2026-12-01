"""Exercise the real Broker TLS entrypoint with a live loopback socket.

Ephemeral test certificates prove that the production listener configuration
requires a trusted client certificate. This is CI-only and does not deploy a
service or use persistent credentials.
"""
from __future__ import annotations

import http.client
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    import anycorn  # noqa: F401
except ImportError:
    ANYCORN_AVAILABLE = False
else:
    ANYCORN_AVAILABLE = True

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _make_ca(common_name: str):
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=2))
        .not_valid_after(now + timedelta(hours=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
        .add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        ), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _issue_leaf(ca_key, ca_cert, common_name: str, *, client: bool):
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=True,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.ExtendedKeyUsage([
            ExtendedKeyUsageOID.CLIENT_AUTH if client else ExtendedKeyUsageOID.SERVER_AUTH
        ]), critical=True)
    )
    if not client:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]),
            critical=False,
        )
    return key, builder.sign(ca_key, hashes.SHA256())


def _write_cert(path: Path, cert) -> None:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _write_key(path: Path, key) -> None:
    path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))


@unittest.skipUnless(ANYCORN_AVAILABLE, "Anycorn is installed by Broker dependency CI")
class BrokerTLSListenerSocketTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)

        server_ca_key, server_ca = _make_ca("JAS-SI server test CA")
        client_ca_key, client_ca = _make_ca("JAS-SI client test CA")
        untrusted_ca_key, untrusted_ca = _make_ca("JAS-SI untrusted client test CA")

        server_key, server_cert = _issue_leaf(
            server_ca_key, server_ca, "localhost", client=False
        )
        client_key, client_cert = _issue_leaf(
            client_ca_key, client_ca, "jas-si-worker-test", client=True
        )
        untrusted_key, untrusted_cert = _issue_leaf(
            untrusted_ca_key, untrusted_ca, "jas-si-untrusted-worker-test", client=True
        )

        cls.server_ca_path = root / "server-ca.pem"
        cls.client_ca_path = root / "client-ca.pem"
        cls.server_cert_path = root / "server-cert.pem"
        cls.server_key_path = root / "server-key.pem"
        cls.client_cert_path = root / "client-cert.pem"
        cls.client_key_path = root / "client-key.pem"
        cls.untrusted_cert_path = root / "untrusted-client-cert.pem"
        cls.untrusted_key_path = root / "untrusted-client-key.pem"

        for path, cert in (
            (cls.server_ca_path, server_ca),
            (cls.client_ca_path, client_ca),
            (cls.server_cert_path, server_cert),
            (cls.client_cert_path, client_cert),
            (cls.untrusted_cert_path, untrusted_cert),
        ):
            _write_cert(path, cert)
        _write_key(cls.server_key_path, server_key)
        _write_key(cls.client_key_path, client_key)
        _write_key(cls.untrusted_key_path, untrusted_key)

        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            cls.port = probe.getsockname()[1]

        repo_root = Path(__file__).resolve().parents[1]
        env = os.environ.copy()
        env["PYTHONPATH"] = os.pathsep.join([
            str(repo_root / "src"),
            env.get("PYTHONPATH", ""),
        ])
        env.update({
            "JAS_SI_CAPABILITY_TLS_SERVER_CERT": str(cls.server_cert_path),
            "JAS_SI_CAPABILITY_TLS_SERVER_KEY": str(cls.server_key_path),
            "JAS_SI_CAPABILITY_TLS_CLIENT_CA": str(cls.client_ca_path),
            "JAS_SI_CAPABILITY_TLS_BIND_HOST": "127.0.0.1",
            "JAS_SI_CAPABILITY_TLS_BIND_PORT": str(cls.port),
        })

        server_script = """
from jas_si_agent import github_capability_tls_server as tls

async def app(scope, receive, send):
    extension = scope.get("extensions", {}).get("tls", {})
    chain = extension.get("client_cert_chain", [])
    body = b"verified-client-certificate" if chain else b"missing-client-certificate"
    await send({"type": "http.response.start", "status": 200 if chain else 401,
                "headers": [(b"content-type", b"text/plain")]})
    await send({"type": "http.response.body", "body": body})

tls.load_application = lambda: app
tls.main()
"""
        cls.log_path = root / "broker-tls-listener.log"
        cls.log_handle = cls.log_path.open("w+", encoding="utf-8")
        cls.server = subprocess.Popen(
            [sys.executable, "-c", server_script],
            cwd=str(repo_root),
            env=env,
            stdout=cls.log_handle,
            stderr=subprocess.STDOUT,
        )

        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if cls.server.poll() is not None:
                cls.log_handle.flush()
                raise RuntimeError(
                    "Broker TLS listener exited during startup: "
                    + cls.log_path.read_text(encoding="utf-8")[-6000:]
                )
            try:
                status, body = cls._request(
                    cert=cls.client_cert_path, key=cls.client_key_path, timeout=1
                )
                if status == 200 and body == b"verified-client-certificate":
                    break
            except (OSError, ssl.SSLError, http.client.HTTPException):
                time.sleep(0.1)
        else:
            cls.server.terminate()
            raise RuntimeError(
                "Broker TLS listener did not become ready: "
                + cls.log_path.read_text(encoding="utf-8")[-6000:]
            )

    @classmethod
    def _request(cls, *, cert=None, key=None, timeout=3):
        context = ssl.create_default_context(cafile=str(cls.server_ca_path))
        if cert is not None and key is not None:
            context.load_cert_chain(str(cert), str(key))
        connection = http.client.HTTPSConnection(
            "localhost", cls.port, context=context, timeout=timeout
        )
        try:
            connection.request("GET", "/")
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    @classmethod
    def tearDownClass(cls):
        server = getattr(cls, "server", None)
        if server is not None and server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=5)
        handle = getattr(cls, "log_handle", None)
        if handle is not None:
            handle.close()
        temp = getattr(cls, "temp", None)
        if temp is not None:
            temp.cleanup()

    def test_trusted_client_certificate_completes_real_listener_handshake(self):
        status, body = self._request(
            cert=self.client_cert_path, key=self.client_key_path
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, b"verified-client-certificate")

    def test_missing_client_certificate_is_rejected(self):
        with self.assertRaises((OSError, ssl.SSLError, http.client.HTTPException)):
            self._request()

    def test_client_certificate_from_untrusted_ca_is_rejected(self):
        with self.assertRaises((OSError, ssl.SSLError, http.client.HTTPException)):
            self._request(
                cert=self.untrusted_cert_path, key=self.untrusted_key_path
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
