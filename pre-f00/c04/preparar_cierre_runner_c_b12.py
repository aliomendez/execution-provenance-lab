"""Candidate runner entry point for staging, attesting and packaging the C-B12 closure."""

import argparse
import os
from pathlib import Path
from stat import S_IMODE

from acreditacion_c_b12_candidata import binding, require
from conservar_cierre_c_b12 import FILENAME, recover
from cotejar_artefacto_formal_c_b12 import BUNDLES, FORMAL_SUBJECTS
from cotejar_atestacion_runner_r10 import REPO_URI
from cotejar_procedencia_acreditacion_c_b12 import FORMAL_WORKFLOW, check_attestation
from cotejar_vinculo_job_formal_c_b12 import JOBS_API, SUBJECT, emit_job_statement, running_job_id
from ensamblar_b12_candidato import canonical, sha, strict
from instrumento_k_c_b12_candidato import produce
from orquestar_acreditacion_c_b12_candidata import complete, export_closure, prepare


JOB_NAME = "c-b12-formal"
DELIVERY = "C-B12-formal-entrega.zip"
MAX_DELIVERY_BYTES = 16 * 1024 * 1024
INPUT_FILES = {
    "instrument": "instrumento-k.py", "predicate_spec": "predicados.json", "candidate": "candidato.py",
    "public_key": "receptor.x25519", "isolator": "aislar.sh", "inputs": "entradas.json", "custody": "custodia-k.json",
}


def check_runner(env, identity):
    repo = REPO_URI.removeprefix("https://github.com/")
    require(env.get("GITHUB_REPOSITORY") == repo and env.get("GITHUB_REF") == "refs/heads/main"
            and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and env.get("RUNNER_ENVIRONMENT") == "github-hosted" and env.get("GITHUB_RUN_ATTEMPT") == "1"
            and env.get("GITHUB_WORKFLOW_REF") == f"{repo}/{FORMAL_WORKFLOW.lstrip('/')}@refs/heads/main"
            and env.get("GITHUB_WORKFLOW_SHA") == env.get("GITHUB_SHA") == identity["commit"]
            and env.get("GITHUB_RUN_ID") == identity["run_id"], "CONTEXTO_DEL_RUNNER_DISCORDANTE")


def write_once(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)


def run_opening(phase, workspace, env):
    """Consume K's fixed files, staging each public subject before its attestation."""
    raw_policy = (workspace / "politica.json").read_bytes()
    policy_pin = env.get("C_B12_POLICY_SHA256")
    require(sha(raw_policy) == policy_pin, "POLITICA_FORMAL_DISCORDANTE")
    policy = strict(raw_policy)
    identity = binding({name: policy[name] for name in (
        "instrumento_k_sha256", "predicados_sha256", "candidato_sha256", "clave_recepcion_sha256",
    )} | {"politica_sha256": policy_pin, "commit": env.get("GITHUB_SHA", ""),
          "run_id": env.get("GITHUB_RUN_ID", ""), "run_attempt": 1})
    check_runner(env, identity)

    commitment_path, start_path = (workspace / name for name in FORMAL_SUBJECTS[:2])
    if phase == "produce":
        assets = {name: (workspace / INPUT_FILES[name]).read_bytes()
                  for name in ("predicate_spec", "candidate", "public_key", "isolator")}
        installed_instrument = (workspace / INPUT_FILES["instrument"]).read_bytes()
        require(sha(installed_instrument) == identity["instrumento_k_sha256"], "INSTRUMENTO_K_DISCORDANTE")
        produce(workspace, identity, raw_policy, (workspace / "nucleo-k.py").read_bytes(), **assets)
        return
    if phase == "start":
        sealed = commitment_path.read_bytes()
        signature = (workspace / BUNDLES[0]).read_bytes()
        check_attestation(sealed, signature, workflow=FORMAL_WORKFLOW, subject=FORMAL_SUBJECTS[0],
                          commit=identity["commit"], run_id=identity["run_id"])
        write_once(start_path, canonical({"tipo": "DT-C-B12-FORMAL-INICIO-v1", "identidad": identity,
                                         "compromiso_previo_sha256": sha(sealed)}))
        return

    assets = {name: (workspace / filename).read_bytes() for name, filename in INPUT_FILES.items()}
    salt = (workspace / "valor-secreto.bin").read_bytes()
    if phase == "commitment":
        sealed, _ = prepare(identity, raw_policy, salt, **assets)
        write_once(commitment_path, sealed)
        return

    require(phase == "complete", "FASE_DE_APERTURA_DISCORDANTE")
    bundles = tuple((workspace / name).read_bytes() for name in BUNDLES[:2])
    complete(workspace, identity, raw_policy, salt, commitment_path.read_bytes(), start_path.read_bytes(),
             bundles, **assets)


def run(phase, workspace, env, receipt_bundle=None, job_bundle=None):
    if phase in ("produce", "commitment", "start", "complete"):
        run_opening(phase, workspace, env)
        return
    sealed = (workspace / FORMAL_SUBJECTS[0]).read_bytes()
    identity = binding(strict(sealed)["identidad"])
    check_runner(env, identity)
    if phase == "receipt":
        receipt, _ = recover(workspace / FILENAME, identity, sealed)
        write_once(workspace / FORMAL_SUBJECTS[-1], receipt)
        return

    snapshot = (workspace / "jobs-in-progress.json").read_bytes()
    job = {"source_url": f"{JOBS_API}/runs/{identity['run_id']}/attempts/1/jobs",
           "expected_name": JOB_NAME, "check_run_id": env.get("C_B12_CHECK_RUN_ID")}
    signature = receipt_bundle.read_bytes()
    if phase == "job":
        receipt, encrypted = recover(workspace / FILENAME, identity, sealed)
        require(receipt == (workspace / FORMAL_SUBJECTS[-1]).read_bytes(), "RECIBO_EN_PREPARACION_DISCORDANTE")
        emit_job_statement(workspace, identity, sealed, receipt, encrypted, signature, snapshot, **job)
        return

    require(phase == "delivery", "FASE_DE_CIERRE_DISCORDANTE")
    start = (workspace / FORMAL_SUBJECTS[1]).read_bytes()
    bundles = tuple((workspace / name).read_bytes() for name in BUNDLES[:2]) + (signature,)
    archive = export_closure(workspace, identity, sealed, start, bundles,
                             job_statement=(workspace / SUBJECT).read_bytes(), job_bundle=job_bundle.read_bytes(),
                             expected_job_id=running_job_id(identity, snapshot, **job),
                             max_unpacked_bytes=MAX_DELIVERY_BYTES)
    write_once(workspace / DELIVERY, archive)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=("produce", "commitment", "start", "complete", "receipt", "job", "delivery"))
    parser.add_argument("workspace", type=Path)
    parser.add_argument("--receipt-bundle", type=Path)
    parser.add_argument("--job-bundle", type=Path)
    args = parser.parse_args()
    try:
        expected = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True) / "c-b12-formal-private"
        require(args.workspace.resolve(strict=True) == expected and expected.is_dir()
                and S_IMODE(expected.stat().st_mode) == 0o700 and expected.stat().st_uid == os.getuid(),
                "ESPACIO_PRIVADO_DEL_RUNNER_DISCORDANTE")
        run(args.phase, args.workspace, os.environ, args.receipt_bundle, args.job_bundle)
    except Exception:
        raise SystemExit(f"C_B12_DETENIDO FASE={args.phase}") from None


if __name__ == "__main__":
    main()
