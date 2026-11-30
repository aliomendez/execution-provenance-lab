"""Fases candidatas de acreditación. Consume bytes suministrados por K, sin generarlos."""

from acreditacion_c_b12_candidata import binding, commitment, require
from adaptar_custodia_k_c_b12 import adapt
from conservar_cierre_c_b12 import FILENAME, persist, recover
from cotejar_artefacto_formal_c_b12 import BUNDLES, ENVELOPE, FORMAL_SUBJECTS, JOB_BUNDLE, JOB_SUBJECT, build_artifact
from ensamblar_b12_candidato import canonical, sha, strict
from entrega_cifrada_acreditacion_c_b12 import run_and_seal


POLICY_CONSTRAINTS = {
    "tipo": "DT-C-B12-FORMAL-POLITICA-v1", "raiz": "PREALTA", "usd_adicionales": 0,
    "autoriza_campana": False, "unico_intento": True,
}


def policy_bytes(*, instrument, predicate_spec, candidate, public_key, isolator):
    return canonical(POLICY_CONSTRAINTS | {field: sha(raw) for field, raw in (
        ("instrumento_k_sha256", instrument), ("predicados_sha256", predicate_spec),
        ("candidato_sha256", candidate), ("clave_recepcion_sha256", public_key), ("aislador_sha256", isolator),
    )})


def check_policy(identity, raw_policy, *, instrument, predicate_spec, candidate, public_key, isolator):
    binding(identity)
    require(sha(raw_policy) == identity["politica_sha256"], "POLITICA_FORMAL_DISCORDANTE")
    expected = policy_bytes(instrument=instrument, predicate_spec=predicate_spec, candidate=candidate,
                            public_key=public_key, isolator=isolator)
    pins = strict(expected)
    require(raw_policy == expected and all(identity[field] == pins[field] for field in identity if field in pins),
            "ACTIVOS_DE_POLITICA_DISCORDANTES")


def prepare(identity, raw_policy, salt, *, instrument, predicate_spec, candidate, public_key, isolator,
            inputs, custody):
    """Check externally fixed pins before preparing the commitment."""
    check_policy(identity, raw_policy, instrument=instrument, predicate_spec=predicate_spec,
                 candidate=candidate, public_key=public_key, isolator=isolator)
    parts = adapt(inputs, custody, predicate_spec)
    return commitment(identity, salt, **parts), parts


def complete(private_workspace, identity, raw_policy, salt, sealed, start, bundles, *,
             instrument, predicate_spec, candidate, public_key, isolator, inputs, custody):
    """Check the same K bytes again, then invoke the attested single-start path."""
    expected, parts = prepare(identity, raw_policy, salt, instrument=instrument, predicate_spec=predicate_spec,
                              candidate=candidate, public_key=public_key, isolator=isolator,
                              inputs=inputs, custody=custody)
    require(expected == sealed, "COMPROMISO_DE_PREPARACION_DISCORDANTE")
    closure = private_workspace / FILENAME
    require(not closure.exists(), "CIERRE_YA_CONSERVADO")
    receipt, encrypted = run_and_seal(private_workspace, identity, sealed, start, bundles, candidate, salt,
                                      public_key_bytes=public_key, isolator_sha256=strict(raw_policy)["aislador_sha256"],
                                      **parts)
    persist(closure, identity, sealed, receipt, encrypted)
    return receipt, encrypted


def export_closure(private_workspace, identity, sealed, start, bundles, *,
                   job_statement, job_bundle, expected_job_id, max_unpacked_bytes):
    """Build delivery from the durable closure without rerunning C or reopening its evidence."""
    receipt, encrypted = recover(private_workspace / FILENAME, identity, sealed)
    parts = dict(zip(FORMAL_SUBJECTS, (sealed, start, receipt), strict=True))
    parts.update(zip(BUNDLES, bundles, strict=True))
    parts.update({ENVELOPE: encrypted, JOB_SUBJECT: job_statement, JOB_BUNDLE: job_bundle})
    return build_artifact(identity, parts, expected_job_id=expected_job_id, max_unpacked_bytes=max_unpacked_bytes)
