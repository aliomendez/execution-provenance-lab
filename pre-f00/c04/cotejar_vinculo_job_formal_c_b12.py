"""Vínculo candidato del job al recibo formal, verificable sin red."""

import re

from acreditacion_c_b12_candidata import binding, require
from conservar_cierre_c_b12 import verify_pair
from cotejar_atestacion_runner_r10 import REPO_URI
from cotejar_procedencia_acreditacion_c_b12 import FORMAL_SUBJECTS, FORMAL_WORKFLOW, check_attestation
from ensamblar_b12_candidato import canonical, sha, strict


SUBJECT = "C-B12-formal-vinculo-job.json"
JOBS_API = REPO_URI.replace("https://github.com/", "https://api.github.com/repos/") + "/actions"


def _single_job(identity, snapshot, *, source_url, expected_name):
    expected = binding(identity)
    run_id = expected["run_id"]
    run_url = f"{JOBS_API}/runs/{run_id}"
    require(source_url == f"{run_url}/attempts/1/jobs", "FUENTE_DE_JOB_DISCORDANTE")
    data = strict(snapshot)
    require(isinstance(data, dict) and type(data.get("total_count")) is int and data["total_count"] == 1
            and isinstance(data.get("jobs"), list) and len(data["jobs"]) == 1,
            "INVENTARIO_DE_JOBS_DISCORDANTE")
    job = data["jobs"][0]
    require(isinstance(job, dict) and type(job.get("id")) is int and job["id"] > 0
            and type(job.get("run_id")) is int and str(job["run_id"]) == run_id
            and type(job.get("run_attempt")) is int and job["run_attempt"] == 1
            and job.get("head_sha") == expected["commit"] and job.get("run_url") == run_url
            and job.get("url") == f"{JOBS_API}/jobs/{job['id']}"
            and isinstance(expected_name, str) and bool(expected_name) and job.get("name") == expected_name,
            "METADATOS_DE_JOB_DISCORDANTES")
    return job


def job_id_from_snapshot(identity, snapshot, *, expected_sha256, source_url, expected_name):
    """Read the independently retained response from the exact attempt's GitHub Jobs API."""
    require(sha(snapshot) == expected_sha256, "FUENTE_DE_JOB_DISCORDANTE")
    job = _single_job(identity, snapshot, source_url=source_url, expected_name=expected_name)
    require(job.get("status") == "completed" and job.get("conclusion") == "success",
            "METADATOS_DE_JOB_DISCORDANTES")
    return str(job["id"])


def job_statement(identity, job_id, receipt, receipt_bundle):
    """The caller must obtain the numeric job ID from the exact platform attempt."""
    require(type(job_id) is str and re.fullmatch(r"[1-9][0-9]*", job_id) is not None, "JOB_ID_INVALIDO")
    return canonical({"tipo": "DT-C-B12-FORMAL-VINCULO-JOB-v1", "identidad": binding(identity),
                      "job_id": job_id, "recibo_sha256": sha(receipt),
                      "atestacion_de_recibo_sha256": sha(receipt_bundle)})


def running_job_id(identity, snapshot, *, source_url, expected_name, check_run_id):
    """Identify the currently executing job using the runner's check run context."""
    job = _single_job(identity, snapshot, source_url=source_url, expected_name=expected_name)
    require(type(check_run_id) is str and re.fullmatch(r"[1-9][0-9]*", check_run_id) is not None,
            "CHECK_RUN_ID_INVALIDO")
    repo_api = JOBS_API.removesuffix("/actions")
    require(job.get("status") == "in_progress" and job.get("conclusion") is None
            and job.get("check_run_url") == f"{repo_api}/check-runs/{check_run_id}",
            "CONTEXTO_DE_JOB_DISCORDANTE")
    return str(job["id"])


def emit_job_statement(directory, identity, sealed, receipt, encrypted, receipt_bundle, snapshot, *,
                       source_url, expected_name, check_run_id):
    """Prepare the exact subject for attestation inside the single approved job."""
    job_id = running_job_id(identity, snapshot, source_url=source_url, expected_name=expected_name,
                            check_run_id=check_run_id)
    verify_pair(identity, sealed, receipt, encrypted)
    check_attestation(receipt, receipt_bundle, workflow=FORMAL_WORKFLOW, subject=FORMAL_SUBJECTS[-1],
                      commit=identity["commit"], run_id=identity["run_id"])
    statement = job_statement(identity, job_id, receipt, receipt_bundle)
    destination = directory / SUBJECT
    with destination.open("xb") as stream:
        stream.write(statement)
    return destination


def verify_job(identity, expected_job_id, receipt, receipt_bundle, statement, statement_bundle):
    """Use the job ID fixed in independently obtained evidence, outside the export."""
    require(statement == job_statement(identity, expected_job_id, receipt, receipt_bundle),
            "VINCULO_JOB_DISCORDANTE")
    pins = {"workflow": FORMAL_WORKFLOW, "commit": identity["commit"], "run_id": identity["run_id"]}
    first_log, first_index, first_time = check_attestation(receipt, receipt_bundle, subject=FORMAL_SUBJECTS[-1],
                                                          **pins)
    last_log, last_index, last_time = check_attestation(statement, statement_bundle, subject=SUBJECT, **pins)
    require(first_log == last_log and first_index < last_index and first_time <= last_time,
            "ORDEN_DE_ATESTACION_DEL_JOB_DISCORDANTE")
    return {"estado": "VINCULO_JOB_COTEJADO", "job_id": expected_job_id, "autoriza_campana": False}
