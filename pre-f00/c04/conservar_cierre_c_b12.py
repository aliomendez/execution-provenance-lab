"""Conservación local candidata del recibo y el sobre cifrado como una sola pieza."""

from base64 import b64decode, b64encode
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from acreditacion_c_b12_candidata import binding, require
from ensamblar_b12_candidato import canonical, sha, strict


FILENAME = "cierre-cifrado.json"


def verify_pair(identity, sealed, receipt, encrypted):
    expected = canonical({"tipo": "DT-C-B12-FORMAL-RECIBO-v1", "identidad": binding(identity),
                          "compromiso_previo_sha256": sha(sealed), "sobre_cifrado_sha256": sha(encrypted)})
    require(bool(encrypted) and receipt == expected, "CIERRE_CIFRADO_DISCORDANTE")


def persist(path, identity, sealed, receipt, encrypted):
    verify_pair(identity, sealed, receipt, encrypted)
    package = canonical({"recibo_base64": b64encode(receipt).decode("ascii"),
                         "sobre_base64": b64encode(encrypted).decode("ascii")})
    with NamedTemporaryFile(dir=path.parent, prefix=".cierre-", delete=False) as stream:
        staging = Path(stream.name)
        try:
            stream.write(package)
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            if os.name == "nt":
                staging.rename(path)
            else:
                os.link(staging, path)
                directory_fd = os.open(path.parent, os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
        finally:
            stream.close()
            staging.unlink(missing_ok=True)


def recover(path, identity, sealed):
    raw = path.read_bytes()
    data = strict(raw)
    require(isinstance(data, dict) and data.keys() == {"recibo_base64", "sobre_base64"}
            and raw == canonical(data), "PAQUETE_DE_CIERRE_DISCORDANTE")
    receipt = b64decode(data["recibo_base64"], validate=True)
    encrypted = b64decode(data["sobre_base64"], validate=True)
    verify_pair(identity, sealed, receipt, encrypted)
    return receipt, encrypted
