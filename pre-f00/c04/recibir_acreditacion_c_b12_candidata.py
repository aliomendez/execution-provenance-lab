"""Enlaza la recepción local al registro independiente del único despacho autorizado."""

from acreditacion_c_b12_candidata import binding, require
from cotejar_procedencia_acreditacion_c_b12 import FORMAL_SUBJECTS
from cotejar_vinculo_job_formal_c_b12 import verify_job
from ensamblar_b12_candidato import canonical, sha, strict
from entrega_cifrada_acreditacion_c_b12 import open_verified


RECORD_TYPE = "DT-C-B12-FORMAL-DESPACHO-AUTORIZADO-v1"


def dispatch_identity(dispatch_record, expected_dispatch_sha256):
    """Use the pin retained in local custody, independently of the incoming evidence."""
    require(sha(dispatch_record) == expected_dispatch_sha256, "REGISTRO_DE_DESPACHO_DISCORDANTE")
    dispatch = strict(dispatch_record)
    require(isinstance(dispatch, dict) and dispatch.keys() == {"tipo", "identidad"}
            and dispatch["tipo"] == RECORD_TYPE and dispatch_record == canonical(dispatch)
            and isinstance(dispatch["identidad"], dict), "FORMATO_DE_DESPACHO_DISCORDANTE")
    return binding(dispatch["identidad"])


def receive(dispatch_record, expected_dispatch_sha256, sealed, start, receipt, encrypted, bundles, private_key, *,
            expected_job_id, job_statement, job_bundle):
    expected = dispatch_identity(dispatch_record, expected_dispatch_sha256)
    offered = strict(receipt)
    require(isinstance(offered, dict) and canonical(offered.get("identidad")) == canonical(expected),
            "RECIBO_DE_OTRO_DESPACHO")
    require(len(bundles) == len(FORMAL_SUBJECTS), "INVENTARIO_DE_ATESTACIONES_DISCORDANTE")
    verify_job(expected, expected_job_id, receipt, bundles[-1], job_statement, job_bundle)
    return open_verified(expected, sealed, start, receipt, encrypted, bundles, private_key)
