"""Primitivas para la futura acreditación de C. Sin generación, lanzamiento ni acceso a custodia."""

from collections import Counter
from datetime import datetime, timedelta
import re

from ensamblar_b12_candidato import DELIVERY_FIELDS, RESPONSE_FIELDS, canonical, sha, strict


CLEAN = ("LIMPIO", "R00_SIN_DEFECTO")
COVERAGE = Counter({("DEFECTUOSO", f"R{n:02d}"): 1 for n in range(1, 11)})
COVERAGE[CLEAN] = 2
PINS = {"instrumento_k_sha256", "politica_sha256", "predicados_sha256", "candidato_sha256",
        "clave_recepcion_sha256"}
RECORD_TYPE = "DT-C-B12-FORMAL-DESPACHO-AUTORIZADO-v1"
MAX_DELIVERY_BYTES = 16 * 1024 * 1024


def require(ok, error):
    if not ok:
        raise ValueError(error)


def binding(identity):
    require(identity.keys() == PINS | {"commit", "run_id", "run_attempt"}
            and all(re.fullmatch(r"[0-9a-f]{64}", identity[field]) for field in PINS)
            and re.fullmatch(r"[0-9a-f]{40}", identity["commit"])
            and re.fullmatch(r"[1-9][0-9]*", identity["run_id"])
            and type(identity["run_attempt"]) is int and identity["run_attempt"] == 1,
            "IDENTIDAD_DE_EJECUCION_DISCORDANTE")
    return identity


def dispatch_identity(dispatch_record, expected_dispatch_sha256):
    """Use the pin retained independently of the incoming evidence."""
    require(sha(dispatch_record) == expected_dispatch_sha256, "REGISTRO_DE_DESPACHO_DISCORDANTE")
    dispatch = strict(dispatch_record)
    require(isinstance(dispatch, dict) and dispatch.keys() == {"tipo", "identidad"}
            and dispatch["tipo"] == RECORD_TYPE and dispatch_record == canonical(dispatch)
            and isinstance(dispatch["identidad"], dict), "FORMATO_DE_DESPACHO_DISCORDANTE")
    return binding(dispatch["identidad"])


def commitment(identity, salt, *, inventory, order, inputs, predicates, gold):
    """Create the public commitment from private bytes supplied by the K instrument."""
    require(type(salt) is bytes and len(salt) == 32, "VALOR_SECRETO_DE_COMPROMISO_INVALIDO")
    require(sha(predicates) == binding(identity)["predicados_sha256"], "PREDICADOS_DISCORDANTES")
    digests = {name: sha(raw) for name, raw in (
        ("inventario", inventory), ("orden", order), ("entradas", inputs), ("predicados", predicates), ("oro", gold)
    )}
    digest = sha(b"DT-C-B12-FORMAL-COMPROMISO-v1\0" + salt + canonical({"identidad": identity, "piezas": digests}))
    return canonical({"tipo": "DT-C-B12-FORMAL-COMPROMISO-v1", "identidad": identity, "compromiso_sha256": digest})


def ordered_rows(data, expected_order):
    require(isinstance(data, dict) and data.keys() == {"expediente_id", "respuestas"}
            and isinstance(data["expediente_id"], str) and data["expediente_id"], "FORMATO_DE_RESPUESTA_INVALIDO")
    rows = data["respuestas"]
    require(isinstance(rows, list)
            and all(isinstance(row, dict) and row.keys() == RESPONSE_FIELDS for row in rows),
            "FORMATO_DE_FILA_INVALIDO")
    require([row["id_opaco"] for row in rows] == expected_order, "ORDEN_O_COBERTURA_DISCORDANTE")
    require(all(isinstance(row["evidencia"], dict) and row["evidencia"] for row in rows), "EVIDENCIA_AUSENTE")
    return rows


def assess(order, gold, first_output):
    """Compare exact decisions and evidence from the first output against K's fixed reference."""
    ids = strict(order)
    require(isinstance(ids, list) and len(ids) == 12 and all(isinstance(key, str) and key for key in ids)
            and len(set(ids)) == 12, "INVENTARIO_DE_IDS_DISCORDANTE")
    reference, observed = strict(gold), strict(first_output)
    expected_rows = ordered_rows(reference, ids)
    require(Counter((row["decision"], row["regla"]) for row in expected_rows) == COVERAGE,
            "COBERTURA_DE_ORO_DISCORDANTE")
    observed_rows = ordered_rows(observed, ids)
    require(observed["expediente_id"] == reference["expediente_id"], "EXPEDIENTE_DISCORDANTE")
    matched = [expected for expected, actual in zip(expected_rows, observed_rows, strict=True)
               if canonical(expected) == canonical(actual)]
    clean = sum((row["decision"], row["regla"]) == CLEAN for row in matched)
    defects = len(matched) - clean
    return {"defectos_exactos": defects, "limpios_exactos": clean, "conforme": defects == 10 and clean == 2}


def verify_opened(sealed, identity, salt, first_output, *, inventory, order, inputs, predicates, gold):
    """Recompute sealed material and score after opening the authenticated envelope."""
    require(sealed == commitment(identity, salt, inventory=inventory, order=order, inputs=inputs,
                                 predicates=predicates, gold=gold), "COMPROMISO_PRIVADO_DISCORDANTE")
    delivery = strict(inputs)
    require(isinstance(delivery, dict) and delivery.keys() == DELIVERY_FIELDS
            and isinstance(delivery["casos"], list)
            and all(isinstance(row, dict) and "id_opaco" in row for row in delivery["casos"])
            and [row["id_opaco"] for row in delivery["casos"]] == strict(order)
            and delivery["expediente_id"] == strict(gold)["expediente_id"], "ENTREGA_DISCORDANTE")
    return assess(order, gold, first_output)


def utc(value):
    time = datetime.fromisoformat(value)
    require(time.utcoffset() == timedelta(0), "INSTANTE_FUERA_DE_UTC")
    return time


def verify_public_chain(identity, sealed, public_receipt, *, sealed_at, executed_at, receipt_at):
    """Check the public commitment and receipt before using the encrypted bytes."""
    require(utc(sealed_at) < utc(executed_at) < utc(receipt_at), "ORDEN_DE_EJECUCION_DISCORDANTE")
    expected = strict(sealed)
    receipt = strict(public_receipt)
    require(isinstance(expected, dict) and expected.keys() == {"tipo", "identidad", "compromiso_sha256"}
            and isinstance(expected["compromiso_sha256"], str)
            and re.fullmatch(r"[0-9a-f]{64}", expected["compromiso_sha256"])
            and sealed == canonical({"tipo": "DT-C-B12-FORMAL-COMPROMISO-v1", "identidad": binding(identity),
                                     "compromiso_sha256": expected["compromiso_sha256"]})
            and isinstance(receipt, dict) and isinstance(receipt.get("sobre_cifrado_sha256"), str)
            and re.fullmatch(r"[0-9a-f]{64}", receipt["sobre_cifrado_sha256"])
            and public_receipt == canonical({"tipo": "DT-C-B12-FORMAL-RECIBO-v1", "identidad": identity,
                                             "compromiso_previo_sha256": sha(sealed),
                                             "sobre_cifrado_sha256": receipt["sobre_cifrado_sha256"]}),
            "CADENA_O_SOBRE_DISCORDANTE")
    return receipt["sobre_cifrado_sha256"]


def verify_chain(identity, sealed, public_receipt, encrypted, *, sealed_at, executed_at, receipt_at):
    expected = verify_public_chain(identity, sealed, public_receipt, sealed_at=sealed_at,
                                   executed_at=executed_at, receipt_at=receipt_at)
    require(sha(encrypted) == expected, "CADENA_O_SOBRE_DISCORDANTE")
    return {"estado": "VINCULOS_COTEJADOS", "autoriza_campana": False}
