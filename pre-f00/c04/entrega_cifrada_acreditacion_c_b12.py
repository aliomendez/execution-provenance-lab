"""Cierre y apertura candidatos de la evidencia de acreditación, sin emitir actos."""

from base64 import b64decode, b64encode

from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from acreditacion_c_b12_candidata import binding, require, verify_opened
from cotejar_procedencia_acreditacion_c_b12 import verify_formal
from ensamblar_b12_candidato import canonical, sha, strict
from supervisar_c_b12_candidato import run_once


SUITE = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_128_GCM)
PIECES = {"inventory", "order", "inputs", "predicates", "gold", "salt", "first_output"}


def context(identity, sealed):
    return canonical({"tipo": "DT-C-B12-FORMAL-ENTREGA-CIFRADA-v1", "identidad": binding(identity),
                      "compromiso_previo_sha256": sha(sealed)})


def check_recipient(identity, public_key):
    require(sha(public_key.public_bytes_raw()) == binding(identity)["clave_recepcion_sha256"],
            "CLAVE_RECEPTORA_DISCORDANTE")


def run_and_seal(private_workspace, identity, sealed, start, bundles, candidate, salt, *,
                 public_key_bytes, isolator_sha256, inventory, order, inputs, predicates, gold):
    """Return a receipt ready for attestation and an envelope after the single capture."""
    public_key = X25519PublicKey.from_public_bytes(public_key_bytes)
    check_recipient(identity, public_key)
    pieces = dict(inventory=inventory, order=order, inputs=inputs, predicates=predicates, gold=gold)
    first_output = run_once(private_workspace, identity, sealed, start, bundles, candidate, salt,
                            isolator_sha256=isolator_sha256, **pieces)
    score = verify_opened(sealed, identity, salt, first_output, **pieces)
    private = pieces | {"salt": salt, "first_output": first_output}
    payload = canonical({
        "piezas_base64": {key: b64encode(value).decode("ascii") for key, value in private.items()},
        "primera_salida_sha256": sha(first_output), "resultado": score,
    })
    encrypted = SUITE.encrypt(payload, public_key, info=context(identity, sealed))
    receipt = canonical({"tipo": "DT-C-B12-FORMAL-RECIBO-v1", "identidad": identity,
                         "compromiso_previo_sha256": sha(sealed), "sobre_cifrado_sha256": sha(encrypted)})
    return receipt, encrypted


def open_verified(identity, sealed, start, receipt, encrypted, bundles, private_key):
    """Verify signed provenance before releasing any plaintext to the custodian."""
    check_recipient(identity, private_key.public_key())
    verify_formal(identity, sealed, start, receipt, encrypted, bundles)
    return _open_authenticated(identity, sealed, encrypted, private_key)


def _open_authenticated(identity, sealed, encrypted, private_key):
    """Check plaintext in memory after the caller has authenticated the exact envelope."""
    raw = SUITE.decrypt(encrypted, private_key, info=context(identity, sealed))
    data = strict(raw)
    require(isinstance(data, dict) and data.keys() == {"piezas_base64", "primera_salida_sha256", "resultado"}
            and isinstance(data["piezas_base64"], dict) and data["piezas_base64"].keys() == PIECES
            and raw == canonical(data), "SOBRE_PRIVADO_DISCORDANTE")
    pieces = {key: b64decode(value, validate=True) for key, value in data["piezas_base64"].items()}
    salt, first_output = pieces.pop("salt"), pieces.pop("first_output")
    require(data["primera_salida_sha256"] == sha(first_output), "PRIMERA_SALIDA_DISCORDANTE")
    score = verify_opened(sealed, identity, salt, first_output, **pieces)
    require(canonical(data["resultado"]) == canonical(score), "RESULTADO_DISCORDANTE")
    return raw
