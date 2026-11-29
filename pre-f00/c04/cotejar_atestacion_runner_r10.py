"""Cotejo sin red de la procedencia y el recibo de la vía pública R10 candidata."""

import argparse
from base64 import b64decode
from importlib.metadata import version
import json
from pathlib import Path
import re

from ensamblar_b12_candidato import sha, strict


REPO = "aliomendez/execution-provenance-lab"
REPO_URI = "https://github.com/" + REPO
WORKFLOW = ".github/workflows/r10-public-proof.yml"
REF = "refs/heads/main"
SIGNER = f"{REPO_URI}/{WORKFLOW}@{REF}"
ISSUER = "https://token.actions.githubusercontent.com"
SAMPLE = "027d98ba756f3e25cdd41623d664941412bed97da431e129b318665b49150aa6"
RESULT = "5ca5e631acfc3576e3126e93f983028d07a569acebc88791336f1f96ab781574"


def check_receipt(receipt, statement, commit, run_id):
    invocation = f"{REPO_URI}/actions/runs/{run_id}/attempts/1"
    if (statement["_type"] != "https://in-toto.io/Statement/v1"
            or statement["predicateType"] != "https://slsa.dev/provenance/v1"
            or statement["subject"] != [{"name": "R10-receipt.json", "digest": {"sha256": sha(receipt)}}]
            or statement["predicate"]["runDetails"]["metadata"]["invocationId"] != invocation):
        raise ValueError("PROCEDENCIA_O_EJECUCION_DISCORDANTE")
    values = strict(receipt)
    expected = {
        "type": "R10-public-proof", "input_sha256": SAMPLE, "repo": REPO, "commit": commit,
        "run_id": run_id, "run_attempt": 1, "runner": "github-hosted", "exit_code": 0,
        "stderr_empty": True, "network_check": "loopback-only/no-route before and after",
        "authorizes_campaign": False,
    }
    if (values.keys() != expected.keys() | {"stdout_base64", "stdout_sha256"}
            or any(type(values[k]) is not type(v) or values[k] != v for k, v in expected.items())):
        raise ValueError("RECIBO_DISCORDANTE")
    raw = b64decode(values["stdout_base64"], validate=True)
    normalized = json.dumps(strict(raw), sort_keys=True, separators=(",", ":")).encode()
    if sha(raw) != values["stdout_sha256"] or sha(normalized) != RESULT:
        raise ValueError("PRIMERA_SALIDA_DISCORDANTE")
    return {"estado": "RECIBO_PUBLICO_R10_COTEJADO", "recibo_sha256": sha(receipt),
            "ejecucion": invocation, "autoriza_campana": False}


def verify(receipt, bundle_data, commit, run_id):
    if not (re.fullmatch(r"[a-f0-9]{40}", commit) and re.fullmatch(r"[1-9][0-9]*", run_id)):
        raise ValueError("PIN_DE_ORIGEN_INVALIDO")
    if version("sigstore") != "4.5.1":
        raise ValueError("VERSION_SIGSTORE_DISCORDANTE")
    from sigstore.models import Bundle
    from sigstore.verify import Verifier, policy as sp

    policy = sp.AllOf([
        sp.Identity(identity=SIGNER, issuer=ISSUER),
        sp.OIDCIssuerV2(ISSUER),
        sp.OIDCBuildSignerURI(SIGNER),
        sp.OIDCBuildSignerDigest(commit),
        sp.OIDCRunnerEnvironment("github-hosted"),
        sp.OIDCSourceRepositoryURI(REPO_URI),
        sp.OIDCSourceRepositoryDigest(commit),
        sp.OIDCSourceRepositoryRef(REF),
        sp.OIDCSourceRepositoryIdentifier("1463005472"),
        sp.OIDCSourceRepositoryOwnerIdentifier("356479802"),
        sp.OIDCBuildConfigURI(SIGNER),
        sp.OIDCBuildConfigDigest(commit),
        sp.OIDCBuildTrigger("workflow_dispatch"),
        sp.OIDCSourceRepositoryVisibility("public"),
    ])
    strict(bundle_data)
    bundle = Bundle.from_json(bundle_data)
    kind, signed = Verifier.production(offline=True).verify_dsse(bundle, policy)
    if kind != "application/vnd.in-toto+json":
        raise ValueError("FORMATO_ATESTACION_DISCORDANTE")
    return check_receipt(receipt, strict(signed), commit, run_id)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("recibo", type=Path)
    parser.add_argument("atestacion", type=Path)
    parser.add_argument("commit", help="Commit fijado por la revisión antes de disparar")
    parser.add_argument("ejecucion", help="ID de la única ejecución iniciada")
    args = parser.parse_args()
    print(json.dumps(verify(args.recibo.read_bytes(), args.atestacion.read_bytes(),
                            args.commit, args.ejecucion), sort_keys=True))


if __name__ == "__main__":
    main()
