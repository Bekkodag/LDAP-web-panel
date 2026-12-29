"""HTTPS sertifikati: administrator bergani yoki o'zimiz yaratgan self-signed."""
import os
import ssl
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

FILES = Path(os.environ.get("FILES_DIR", "/run/adpanel"))
context: ssl.SSLContext | None = None  # serve.py o'rnatadi


def paths(data_dir: str, host: str | None = None) -> tuple[str, str]:
    """Sertifikat va kalit yo'li. host berilsa, self-signed sertifikat shu nomga moslanadi."""
    crt, key = FILES / "tls.crt", FILES / "tls.key"
    if crt.is_file() and key.is_file():
        return str(crt), str(key)
    crt, key = Path(data_dir) / "selfsigned.crt", Path(data_dir) / "selfsigned.key"
    if not (crt.is_file() and key.is_file()) or (host and _name(crt) != host):
        _create(crt, key, host or "adpanel.local")
    return str(crt), str(key)


def use(data_dir: str, host: str) -> None:
    """Panel nomi o'zgarsa, yangi ulanishlar restartsiz yangi sertifikatni oladi."""
    files = paths(data_dir, host)
    if context:
        context.load_cert_chain(*files)


def _name(crt: Path) -> str:
    cert = x509.load_pem_x509_certificate(crt.read_bytes())
    if cert.not_valid_after_utc < datetime.now(timezone.utc) + timedelta(days=30):
        return ""
    return cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)[0]


def _create(crt: Path, key: Path, host: str) -> None:
    private = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, host[:64])])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(private.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(days=825))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(private, hashes.SHA256()))
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    with open(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
        f.write(pem)
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
