"""Helpers that a lab runs inside its own container, never on the host.

    in_runner.py certs NAME...                    print throwaway certificates as JSON
    in_runner.py pending "URL..." HOST PORT[,PORT]  print what does not answer yet, as JSON
"""

from __future__ import annotations

import datetime
import http.client
import json
import socket
import ssl
import sys
from urllib.parse import urlsplit

def certs(names: list[str]) -> dict[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = datetime.datetime.now(datetime.timezone.utc)

    def issue(name, issuer=None, issuer_key=None, san=None):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        b = (x509.CertificateBuilder().subject_name(subject)
             .issuer_name(issuer.subject if issuer else subject)
             .public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now - datetime.timedelta(days=1))
             .not_valid_after(now + datetime.timedelta(days=7))
             .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), True))
        if san:
            b = b.add_extension(x509.SubjectAlternativeName(
                [x509.DNSName(n) for n in san]), False)
        return b.sign(issuer_key or key, hashes.SHA256()), key

    def pem(cert):
        return cert.public_bytes(serialization.Encoding.PEM).decode()

    ca, ca_key = issue("w4f lab CA")
    leaf, leaf_key = issue(names[0], ca, ca_key, names)
    key = leaf_key.private_bytes(serialization.Encoding.PEM,
                                 serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption()).decode()
    return {"ca.pem": pem(ca), "leaf.pem": pem(leaf), "leaf.key": key,
            "both.pem": pem(leaf) + key}


def pending(urls: list[str], pairs: list[str]) -> list[str]:
    """Ports that refuse TCP, then sites whose page does not come through yet."""
    out = []
    for host, ports in zip(pairs[::2], pairs[1::2]):
        for port in ports.split(","):
            try:
                socket.create_connection((host, int(port)), 2).close()
            except OSError as e:
                out.append(f"{host}:{port} ({e})")
    for url in urls if not out else ():
        u = urlsplit(url)
        try:
            c = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=5,
                                            context=ssl._create_unverified_context())
            c.request("GET", u.path or "/")
            status = c.getresponse().status
            if status != 200:
                out.append(f"{url} answered {status}")
        except (OSError, http.client.HTTPException) as e:
            out.append(f"{url} ({e})")
    return out


if __name__ == "__main__":
    print(json.dumps(certs(sys.argv[2:]) if sys.argv[1] == "certs"
                     else pending(sys.argv[2].split(), sys.argv[3:])))
