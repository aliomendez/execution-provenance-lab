"""Cotejo candidato de procedencia de la acreditación formal, sin red ni ejecución."""

from datetime import datetime, timezone
from importlib.metadata import version
import re

from acreditacion_c_b12_candidata import binding, commitment, require, verify_public_chain
from cotejar_atestacion_runner_r10 import ISSUER, REF, REPO_URI
from ensamblar_b12_candidato import canonical, sha, strict


FORMAL_WORKFLOW = ".github/workflows/c-b12-formal-accreditation.yml"
PREFLIGHT_WORKFLOW = ".github/workflows/c-b12-public-transport.yml"
PREFLIGHT_AUDIENCE = "urn:dt:c-b12:contabo:preflight:"
PREFLIGHT_SHA256 = "7e461bd8a45685c00a5c3c0d330fc06fa76fb02d3b652f00f60c0ded5156253c"
CONTABO_HOST = "vmi3784093.contaboserver.net"
FORMAL_SUBJECTS = ("C-B12-formal-compromiso.json", "C-B12-formal-inicio.json", "C-B12-formal-recibo.json")


def check_runner(env, identity, *, workflow=FORMAL_WORKFLOW):
    repo = REPO_URI.removeprefix("https://github.com/")
    require(env.get("GITHUB_REPOSITORY") == repo and env.get("GITHUB_REF") == REF
            and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and env.get("RUNNER_ENVIRONMENT") == "github-hosted" and env.get("GITHUB_RUN_ATTEMPT") == "1"
            and env.get("GITHUB_WORKFLOW_REF") == f"{repo}/{workflow}@{REF}"
            and env.get("GITHUB_WORKFLOW_SHA") == env.get("GITHUB_SHA") == identity["commit"]
            and env.get("GITHUB_RUN_ID") == identity["run_id"], "CONTEXTO_DEL_RUNNER_DISCORDANTE")


def check_attestation(raw, bundle, *, workflow, subject, commit, run_id, verifier=None):
    require(version("sigstore") == "4.5.1", "VERSION_SIGSTORE_DISCORDANTE")
    from sigstore.models import Bundle
    from sigstore.verify import Verifier, policy as sp

    signer = f"{REPO_URI}/{workflow}@{REF}"
    policy = sp.AllOf([
        sp.Identity(identity=signer, issuer=ISSUER), sp.OIDCIssuerV2(ISSUER), sp.OIDCBuildSignerURI(signer),
        sp.OIDCBuildSignerDigest(commit), sp.OIDCRunnerEnvironment("github-hosted"),
        sp.OIDCSourceRepositoryURI(REPO_URI), sp.OIDCSourceRepositoryDigest(commit), sp.OIDCSourceRepositoryRef(REF),
        sp.OIDCSourceRepositoryIdentifier("1463005472"), sp.OIDCSourceRepositoryOwnerIdentifier("356479802"),
        sp.OIDCBuildConfigURI(signer), sp.OIDCBuildConfigDigest(commit), sp.OIDCBuildTrigger("workflow_dispatch"),
        sp.OIDCSourceRepositoryVisibility("public"),
    ])
    material = strict(bundle)["verificationMaterial"]["tlogEntries"]
    require(len(material) == 1, "REGISTRO_DE_TRANSPARENCIA_AMBIGUO")
    log = material[0]
    require(bool(log.get("inclusionPromise", {}).get("signedEntryTimestamp"))
            and bool(log.get("inclusionProof")) and bool(log["logId"]["keyId"])
            and bool(re.fullmatch(r"[1-9][0-9]*", log["integratedTime"]))
            and bool(re.fullmatch(r"0|[1-9][0-9]*", log["logIndex"])), "TIEMPO_O_INCLUSION_NO_FIRMADOS")
    if verifier is None:
        verifier = Verifier.production(offline=True)
    kind, signed = verifier.verify_dsse(Bundle.from_json(bundle), policy)
    statement = strict(signed)
    invocation = f"{REPO_URI}/actions/runs/{run_id}/attempts/1"
    require(kind == "application/vnd.in-toto+json"
            and statement["_type"] == "https://in-toto.io/Statement/v1"
            and statement["predicateType"] == "https://slsa.dev/provenance/v1"
            and statement["subject"] == [{"name": subject, "digest": {"sha256": sha(raw)}}]
            and statement["predicate"]["runDetails"]["metadata"]["invocationId"] == invocation,
            "SUJETO_O_INVOCACION_DISCORDANTE")
    return log["logId"]["keyId"], int(log["logIndex"]), int(log["integratedTime"])


def verify_checkpoints(identity, documents, bundles, *, verifier=None):
    binding(identity)
    require(len(documents) in (2, 3), "NUMERO_DE_MARCAS_DISCORDANTE")
    sealed, start = documents[:2]
    require(start == canonical({"tipo": "DT-C-B12-FORMAL-INICIO-v1", "identidad": identity,
                                "compromiso_previo_sha256": sha(sealed)}), "MARCA_DE_INICIO_DISCORDANTE")
    checkpoints = [
        check_attestation(raw, bundle, workflow=FORMAL_WORKFLOW, subject=subject,
                          commit=identity["commit"], run_id=identity["run_id"], verifier=verifier)
        for subject, raw, bundle in zip(FORMAL_SUBJECTS[:len(documents)], documents, bundles, strict=True)
    ]
    logs, indexes, seconds = zip(*checkpoints, strict=True)
    require(len(set(logs)) == 1 and indexes == tuple(sorted(set(indexes))), "ORDEN_REKOR_DISCORDANTE")
    return seconds


def claim_start(identity, sealed, start, bundles, candidate, salt, claim_file, *,
                inventory, order, inputs, predicates, gold):
    """Consume the attested start in the private K workspace before exposing bytes to C."""
    times = verify_checkpoints(identity, (sealed, start), bundles)
    require(times[0] < times[1], "ORDEN_DE_EJECUCION_DISCORDANTE")
    require(sha(candidate) == identity["candidato_sha256"], "CANDIDATO_DISCORDANTE")
    require(sealed == commitment(identity, salt, inventory=inventory, order=order, inputs=inputs,
                                 predicates=predicates, gold=gold), "COMPROMISO_PRIVADO_DISCORDANTE")
    with claim_file.open("xb") as stream:
        stream.write(canonical({"identidad": identity, "marca_de_inicio_sha256": sha(start)}))
    return candidate, inputs


def verify_public_formal(identity, sealed, start, receipt, bundles, *, verifier=None):
    seconds = verify_checkpoints(identity, (sealed, start, receipt), bundles, verifier=verifier)
    times = [datetime.fromtimestamp(value, tz=timezone.utc).isoformat() for value in seconds]
    return verify_public_chain(identity, sealed, receipt, sealed_at=times[0],
                               executed_at=times[1], receipt_at=times[2])


def verify_formal(identity, sealed, start, receipt, encrypted, bundles):
    expected = verify_public_formal(identity, sealed, start, receipt, bundles)
    require(sha(encrypted) == expected, "CADENA_O_SOBRE_DISCORDANTE")
    return {"estado": "VINCULOS_COTEJADOS", "autoriza_campana": False}
