"""Candidate K producer for independent review. No standalone generation entry point."""

import secrets
from pathlib import Path
from types import ModuleType

from acreditacion_c_b12_candidata import require
from adaptar_custodia_k_c_b12 import HISTORICAL_CORE, adapt
from ensamblar_b12_candidato import sha
from orquestar_acreditacion_c_b12_candidata import check_policy


def _load_core(raw):
    require(sha(raw) == HISTORICAL_CORE, "NUCLEO_K_DISCORDANTE")
    module = ModuleType("nucleo_k_c_b12_fijado")
    exec(compile(raw, "nucleo_k_c_b12_fijado.py", "exec"), module.__dict__)
    return module


def produce(workspace, identity, raw_policy, core_bytes, *, predicate_spec, candidate, public_key, isolator):
    """Prepare private input files in K's fresh runner workspace after policy verification."""
    instrument = Path(__file__).read_bytes()
    check_policy(identity, raw_policy, instrument=instrument, predicate_spec=predicate_spec,
                 candidate=candidate, public_key=public_key, isolator=isolator)
    core = _load_core(core_bytes)
    destinations = (workspace / "entradas.json", workspace / "custodia-k.json", workspace / "valor-secreto.bin")
    require(not any(path.exists() or path.is_symlink() for path in destinations), "INSUMOS_K_YA_PRESENTES")
    staging = workspace / "generacion-k-consumida"
    staging.mkdir(mode=0o700)
    delivery, custody, audit = (staging / name for name in ("entrega", "custodia", "auditoria"))
    for directory in (delivery, custody, audit):
        directory.mkdir(mode=0o700)

    rng = secrets.SystemRandom()
    defects = [(f"D{index:02d}", f"R{index:02d}") for index in range(1, 11)]
    cases = []
    for condition, rule in (*defects, ("C01", "R00_SIN_DEFECTO"), ("C02", "R00_SIN_DEFECTO")):
        case = core._construir_caso_base_sintetico(rng, num_items=4, dominio=core.DOMINIOS_SINTETICOS[0])
        if condition.startswith("D"):
            core._inyectar_defecto_en_caso(case, condition, rng.randrange(4))
        cases.append((condition, rule, case))
    permutation = list(range(len(cases)))
    rng.shuffle(permutation)
    ids = [f"CASE-{secrets.token_hex(12).upper()}" for _ in cases]
    core._empaquetar_y_persistir_expediente(
        cases, permutation, ids, f"EXPEDIENTE-K-{secrets.token_hex(12).upper()}", delivery, custody, audit,
        {"id_tercero_k": "DR2-03-C-B12-K", "referencia_entorno_k": f"run/{identity['run_id']}/attempt/1"},
    )
    raw_inputs = (delivery / "ENTRADAS_C.json").read_bytes()
    raw_custody = (custody / "CUSTODIA_K.json").read_bytes()
    adapt(raw_inputs, raw_custody, predicate_spec)
    for destination, raw in zip(destinations, (raw_inputs, raw_custody, secrets.token_bytes(32)), strict=True):
        with destination.open("xb") as stream:
            stream.write(raw)
