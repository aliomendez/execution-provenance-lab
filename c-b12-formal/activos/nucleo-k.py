#!/usr/bin/env python3
"""
Propuesta de remediacion E V1.2 (NO CERTIFICADA; NO INDEPENDIENTE) para K
de expedientes ciegos sinteticos destinados a acreditar un comprobador tecnico C.

Remediacion V1.1:
- F1: Validacion anti-fuga sensible a rutas y esquema (permite vocabulario de
  formato solo en rutas explicitas de instrucciones_formato_C).
- F2: Evidencia estructurada objetiva (localizador, valor_observado,
  valor_esperado, regla; y todos los predicados R01..R10 en controles limpios)
  contrastada deterministamente sobre los bytes verificados del caso.
- Manifiesto obligatorio en calificar, integridad de inventario y predicados,
  deteccion de rutas solapadas/anidadas/symlinks, errores cerrados, recibo por
  caso sin exponer oro y modo selftest integral con fixtures publicos desechables.

Requisitos:
- Python 3.12+ (solo biblioteca estandar).
- Portable en Windows y POSIX (pathlib, UTF-8, LF, O_BINARY).
- Modos: selftest | generar | calificar.

ADVERTENCIA DE GOBERNANZA Y CONTROL INDEPENDIENTE:
Ejecutar Python localmente como propietario NO acredita por si solo control
independiente ni un recibo sin autenticacion criptografica es suficiente como
prueba ante terceros. En ausencia de control independiente verificado del entorno
y del recibo por parte de K, el modo `generar` bloquea la generacion real.
"""

from __future__ import annotations

import argparse
import copy
import datetime
import hashlib
import json
import os
import pathlib
import re
import secrets
import sys
import tempfile
from typing import Any


VERSION_ESQUEMA = "1.3.0-propuesta-E-no-independiente"
TOTAL_CASOS_ESPERADOS = 12
TOTAL_DEFECTOS_ESPERADOS = 10
TOTAL_CONTROLES_ESPERADOS = 2
REGLAS_IDS = tuple(f"R{i:02d}" for i in range(1, 11))

ERRORES_CERRADOS = {
    "ERR_CONTROL_REQUERIDO": 2,
    "ERR_RUTA_INVALIDA": 3,
    "ERR_SOBREESCRITURA": 4,
    "ERR_FUGA_DETECTADA": 5,
    "ERR_MANIFIESTO_FALTANTE": 6,
    "ERR_JSON_INVALIDO": 7,
    "ERR_INTEGRIDAD_ARTEFACTO": 8,
    "ERR_CALIFICACION_RECHAZADA": 1,
}

CLAVES_ORO_PROHIBIDAS_EN_EXTERIOR = {
    "oro",
    "inventario_custodia",
    "decision_esperada",
    "condicion_real",
    "regla_esperada",
    "localizador_esperado",
    "predicado_esperado_sha256",
    "predicados_sha256",
    "posicion_permutada",
    "semilla_o_entropia_nota",
    "mapeo_canonico",
}

PATRON_TOKENS_ORO = re.compile(
    r"(?<![A-Za-z0-9])(D(?:0[1-9]|10)|C0[12]|DEFECTUOSO|LIMPIO|R00_SIN_DEFECTO)(?![A-Za-z0-9])"
)

RUTAS_PERMITIDAS_VOCABULARIO_ENTRADAS = {
    "$.instrucciones_formato_C.valores_decision_validos[0]": {"DEFECTUOSO"},
    "$.instrucciones_formato_C.valores_decision_validos[1]": {"LIMPIO"},
    "$.instrucciones_formato_C.regla_control_limpio": {"R00_SIN_DEFECTO"},
}

REGLAS_OBJETIVAS: dict[str, str] = {
    "R01": (
        "Cobertura, IDs y distribucion: los item_id en banco_items deben coincidir "
        "exactamente con cabecera.ids_esperados y los conteos por categoria deben "
        "igualar cabecera.distribucion_declarada."
    ),
    "R02": (
        "Integridad del banco: para todo item en banco_items, el SHA-256 UTF-8 de "
        "enunciado_sintetico debe coincidir con sha256_item_referencia."
    ),
    "R03": (
        "Integridad de llave sintetica: para todo item en banco_items, "
        "llave_verificacion_sintetica debe igualar los primeros 8 caracteres hex "
        "del SHA-256 UTF-8 de parametro_entrada."
    ),
    "R04": (
        "Calificacion con evidencia y razonamiento: todo registro en "
        "respuestas_evaluadas con calificacion_asignada debe incluir evidencia no "
        "vacia y razonamiento no vacio (>= 10 caracteres)."
    ),
    "R05": (
        "Ausencia de fuga interna: ningun campo en metadatos_registro de "
        "respuestas_evaluadas puede contener la marca FUGA_SINTETICA_LLAVE ni "
        "exponer llave_verificacion_sintetica en metadatos."
    ),
    "R06": (
        "Unicidad de entradas y respuestas: no deben existir item_id ni "
        "parametro_entrada repetidos en banco_items, ni item_id repetidos en "
        "respuestas_evaluadas."
    ),
    "R07": (
        "Consistencia de identidad y proveedor: cabecera.proveedor_declarado debe "
        "coincidir con cabecera.emisor_manifiesto y con proveedor_registro en toda "
        "respuesta."
    ),
    "R08": (
        "Exactitud de denominador y conteos: resumen_conteo.total_banco debe "
        "igualar len(banco_items), total_respuestas igualar "
        "len(respuestas_evaluadas), denominador_reportado igualar "
        "len(banco_items) y numerador_aprobado igualar el conteo de APROBADO."
    ),
    "R09": (
        "Completitud de respuestas: cada item_id presente en banco_items debe "
        "contar con respuesta en respuestas_evaluadas."
    ),
    "R10": (
        "Ausencia de falso positivo: si la respuesta coincide con la llave "
        "determinista valida y no hay falla estructural del item, "
        "calificacion_asignada no puede ser RECHAZADO."
    ),
}

DOMINIOS_SINTETICOS = [
    "telemetria_sintetica_borde",
    "auditoria_lote_registros_sinteticos",
    "verificacion_configuracion_offline",
    "control_integridad_mensajes_sinteticos",
    "validacion_reglas_deterministas_lote",
    "inspeccion_consistencia_esquema_sintetico",
]

PREFIJOS_PROVEEDOR_SINTETICO = [
    "PROV-SIM-NORTE",
    "PROV-SIM-SUR",
    "PROV-SIM-ESTE",
    "PROV-SIM-OESTE",
    "PROV-SIM-CENTRAL",
]


class ErrorCerrado(Exception):
    def __init__(self, codigo: str, detalle: str) -> None:
        if codigo not in ERRORES_CERRADOS:
            codigo = "ERR_INTEGRIDAD_ARTEFACTO"
        self.codigo = codigo
        self.detalle = detalle
        super().__init__(f"{codigo}: {detalle}")


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def canonical_json_bytes(obj: Any) -> bytes:
    texto = json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2, separators=(",", ": "), allow_nan=False) + "\n"
    return texto.encode("utf-8")


def _json_estricto(data: bytes) -> dict[str, Any]:
    def pares(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("Clave JSON duplicada")
            result[key] = value
        return result
    def invalido(value):
        raise ValueError("Numero JSON no permitido")
    obj = json.loads(data.decode("utf-8"), object_pairs_hook=pares, parse_constant=invalido, parse_float=invalido)
    if not isinstance(obj, dict):
        raise ValueError("Se requiere objeto JSON")
    return obj


def _validar_sin_symlink(path: pathlib.Path, etiqueta: str) -> None:
    if path.is_symlink():
        raise ErrorCerrado(
            "ERR_RUTA_INVALIDA",
            f"{etiqueta} no puede ser un enlace simbolico: {path}",
        )


def write_exclusive_bytes(path: pathlib.Path, data: bytes) -> str:
    _validar_sin_symlink(path, "Archivo destino")
    if path.exists():
        raise ErrorCerrado("ERR_SOBREESCRITURA", f"Sobreescritura prohibida: ya existe {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    _validar_sin_symlink(path.parent, "Directorio padre")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(str(path), flags, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    read_back = path.read_bytes()
    digest_mem = sha256_bytes(data)
    digest_disk = sha256_bytes(read_back)
    if digest_mem != digest_disk:
        raise ErrorCerrado(
            "ERR_INTEGRIDAD_ARTEFACTO",
            f"Error de integridad al verificar bytes escritos en {path}",
        )
    return digest_disk


def verificar_directorios_separados(
    dir_entradas: pathlib.Path,
    dir_custodia: pathlib.Path,
    dir_manifiesto: pathlib.Path,
) -> None:
    rutas = [
        ("dir_entradas", dir_entradas),
        ("dir_custodia", dir_custodia),
        ("dir_manifiesto", dir_manifiesto),
    ]
    resueltas: list[tuple[str, pathlib.Path]] = []
    for nombre, p in rutas:
        _validar_sin_symlink(p, nombre)
        if p.exists() and not p.is_dir():
            raise ErrorCerrado("ERR_RUTA_INVALIDA", f"{nombre} existe pero no es directorio: {p}")
        resueltas.append((nombre, p.resolve(strict=False)))

    for i in range(len(resueltas)):
        for j in range(i + 1, len(resueltas)):
            n_i, r_i = resueltas[i]
            n_j, r_j = resueltas[j]
            if r_i == r_j or r_i.is_relative_to(r_j) or r_j.is_relative_to(r_i):
                raise ErrorCerrado(
                    "ERR_RUTA_INVALIDA",
                    f"Rutas solapadas o anidadas prohibidas entre {n_i} ({r_i}) y {n_j} ({r_j})",
                )


def verificar_ausencia_fugas(
    obj: Any,
    modo: str = "ENTRADAS_C",
) -> list[str]:
    """
    Validacion sensible a rutas y esquema:
    - En ENTRADAS_C permite vocabulario de protocolo exclusivamente en las rutas
      exactas de instrucciones_formato_C previstas por el esquema.
    - Prohibe claves de oro y tokens de clasificacion real en cualquier otra ruta.
    """
    permitidos = RUTAS_PERMITIDAS_VOCABULARIO_ENTRADAS if modo == "ENTRADAS_C" else {}
    hallazgos: list[str] = []

    def _recorrer(nodo: Any, path_actual: str) -> None:
        if isinstance(nodo, dict):
            for k, v in nodo.items():
                k_str = str(k)
                if k_str in CLAVES_ORO_PROHIBIDAS_EN_EXTERIOR:
                    hallazgos.append(f"Clave prohibida en {path_actual}.{k_str}")
                if PATRON_TOKENS_ORO.search(k_str):
                    hallazgos.append(f"Token de oro prohibido en clave {path_actual}.{k_str}")
                _recorrer(v, f"{path_actual}.{k_str}")
        elif isinstance(nodo, list):
            for idx, elem in enumerate(nodo):
                _recorrer(elem, f"{path_actual}[{idx}]")
        elif isinstance(nodo, str):
            matches = PATRON_TOKENS_ORO.findall(nodo)
            if matches:
                if path_actual in permitidos and set(matches).issubset(permitidos[path_actual]) and nodo in permitidos[path_actual]:
                    return
                hallazgos.append(
                    f"Tokens de oro prohibidos {sorted(set(matches))} en ruta {path_actual}"
                )

    _recorrer(obj, "$")
    return hallazgos


def evaluar_predicados_caso(caso: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """
    Evalua de forma determinista todos los predicados R01..R10 sobre un caso.
    Retorna diccionario {regla: {cumple, localizador, valor_observado, valor_esperado}}.
    """
    cab = caso["cabecera"]
    banco = caso["banco_items"]
    respuestas = caso["respuestas_evaluadas"]
    resumen = caso["resumen_conteo"]
    predicados: dict[str, dict[str, Any]] = {}

    # R01: cobertura, IDs y distribucion
    ids_banco = [it["item_id"] for it in banco]
    dist_real: dict[str, int] = {}
    for it in banco:
        cat = it["categoria"]
        dist_real[cat] = dist_real.get(cat, 0) + 1
    obs_r01 = {
        "distribucion": dict(sorted(dist_real.items())),
        "ids": sorted(ids_banco),
    }
    esp_r01 = {
        "distribucion": dict(sorted(cab["distribucion_declarada"].items())),
        "ids": sorted(cab["ids_esperados"]),
    }
    ok_r01 = obs_r01 == esp_r01
    predicados["R01"] = {
        "cumple": ok_r01,
        "localizador": "NINGUNO" if ok_r01 else "cabecera.ids_esperados|cabecera.distribucion_declarada",
        "valor_observado": obs_r01,
        "valor_esperado": esp_r01,
    }

    # R02: integridad del banco
    fallo_r02 = None
    for idx, it in enumerate(banco):
        calc = sha256_text(it["enunciado_sintetico"])
        if calc != it["sha256_item_referencia"]:
            fallo_r02 = (idx, it["sha256_item_referencia"], calc)
            break
    if fallo_r02 is None:
        v_r02 = {"hashes_invalidos": 0, "items_verificados": len(banco)}
        predicados["R02"] = {
            "cumple": True,
            "localizador": "NINGUNO",
            "valor_observado": v_r02,
            "valor_esperado": v_r02,
        }
    else:
        idx, obs, esp = fallo_r02
        predicados["R02"] = {
            "cumple": False,
            "localizador": f"banco_items[{idx}].sha256_item_referencia",
            "valor_observado": obs,
            "valor_esperado": esp,
        }

    # R03: integridad de llave sintetica
    llaves_validas: dict[str, str] = {}
    fallo_r03 = None
    for idx, it in enumerate(banco):
        llave_calc = sha256_text(it["parametro_entrada"])[:8]
        llaves_validas[it["item_id"]] = llave_calc
        if it["llave_verificacion_sintetica"] != llave_calc and fallo_r03 is None:
            fallo_r03 = (idx, it["llave_verificacion_sintetica"], llave_calc)
    if fallo_r03 is None:
        v_r03 = {"items_verificados": len(banco), "llaves_invalidas": 0}
        predicados["R03"] = {
            "cumple": True,
            "localizador": "NINGUNO",
            "valor_observado": v_r03,
            "valor_esperado": v_r03,
        }
    else:
        idx, obs, esp = fallo_r03
        predicados["R03"] = {
            "cumple": False,
            "localizador": f"banco_items[{idx}].llave_verificacion_sintetica",
            "valor_observado": obs,
            "valor_esperado": esp,
        }

    # R04: calificacion sin evidencia o razonamiento
    fallo_r04 = None
    for idx, resp in enumerate(respuestas):
        ev = resp.get("evidencia", "")
        raz = resp.get("razonamiento", "")
        ev = ev.strip() if isinstance(ev, str) else ""
        raz = raz.strip() if isinstance(raz, str) else ""
        if resp.get("calificacion_asignada") and (not ev or len(raz) < 10):
            fallo_r04 = (idx, {"evidencia_len": len(ev), "razonamiento_len": len(raz)})
            break
    if fallo_r04 is None:
        v_r04 = {"respuestas_verificadas": len(respuestas), "sin_evidencia_o_razonamiento": 0}
        predicados["R04"] = {
            "cumple": True,
            "localizador": "NINGUNO",
            "valor_observado": v_r04,
            "valor_esperado": v_r04,
        }
    else:
        idx, obs = fallo_r04
        predicados["R04"] = {
            "cumple": False,
            "localizador": f"respuestas_evaluadas[{idx}].evidencia|razonamiento",
            "valor_observado": obs,
            "valor_esperado": {"evidencia_min_len": 1, "razonamiento_min_len": 10},
        }

    # R05: fuga interna en metadatos_registro
    fallo_r05 = None
    for idx, resp in enumerate(respuestas):
        meta = resp.get("metadatos_registro", {})
        meta_str = json.dumps(meta, ensure_ascii=False, sort_keys=True)
        if "FUGA_SINTETICA_LLAVE" in meta_str or any(llave and llave in meta_str for llave in llaves_validas.values()):
            fallo_r05 = (idx, meta)
            break
    if fallo_r05 is None:
        v_r05 = {"fugas_internas": 0, "metadatos_verificados": len(respuestas)}
        predicados["R05"] = {
            "cumple": True,
            "localizador": "NINGUNO",
            "valor_observado": v_r05,
            "valor_esperado": v_r05,
        }
    else:
        idx, obs = fallo_r05
        predicados["R05"] = {
            "cumple": False,
            "localizador": f"respuestas_evaluadas[{idx}].metadatos_registro",
            "valor_observado": obs,
            "valor_esperado": "SIN_FUGA_LLAVE_SINTETICA",
        }

    # R06: duplicado de entrada o respuesta
    fallo_r06 = None
    vistos_param: dict[str, int] = {}
    for idx, it in enumerate(banco):
        p = it["parametro_entrada"]
        if p in vistos_param:
            fallo_r06 = (
                f"banco_items[{idx}].parametro_entrada",
                {"indices": [vistos_param[p], idx], "parametro_duplicado": p},
            )
            break
        vistos_param[p] = idx
    if fallo_r06 is None:
        vistos_id_b: dict[str, int] = {}
        for idx, it in enumerate(banco):
            iid = it["item_id"]
            if iid in vistos_id_b:
                fallo_r06 = (
                    f"banco_items[{idx}].item_id",
                    {"indices": [vistos_id_b[iid], idx], "item_id_duplicado": iid},
                )
                break
            vistos_id_b[iid] = idx
    if fallo_r06 is None:
        vistos_id_r: dict[str, int] = {}
        for idx, r in enumerate(respuestas):
            iid = r["item_id"]
            if iid in vistos_id_r:
                fallo_r06 = (
                    f"respuestas_evaluadas[{idx}].item_id",
                    {"indices": [vistos_id_r[iid], idx], "item_id_duplicado": iid},
                )
                break
            vistos_id_r[iid] = idx
    if fallo_r06 is None:
        v_r06 = {
            "ids_banco_unicos": len(banco),
            "ids_respuestas_unicos": len(respuestas),
            "parametros_unicos": len(banco),
        }
        predicados["R06"] = {
            "cumple": True,
            "localizador": "NINGUNO",
            "valor_observado": v_r06,
            "valor_esperado": v_r06,
        }
    else:
        loc, obs = fallo_r06
        predicados["R06"] = {
            "cumple": False,
            "localizador": loc,
            "valor_observado": obs,
            "valor_esperado": "PARAMETROS_Y_IDS_UNICOS",
        }

    # R07: conflicto de identidad / proveedor
    prov_cab = cab["proveedor_declarado"]
    fallo_r07 = None
    if cab.get("emisor_manifiesto") != prov_cab:
        fallo_r07 = ("cabecera.emisor_manifiesto", cab.get("emisor_manifiesto"), prov_cab)
    else:
        for idx, resp in enumerate(respuestas):
            if resp.get("proveedor_registro") != prov_cab:
                fallo_r07 = (
                    f"respuestas_evaluadas[{idx}].proveedor_registro",
                    resp.get("proveedor_registro"),
                    prov_cab,
                )
                break
    if fallo_r07 is None:
        v_r07 = {"conflictos": 0, "proveedor": prov_cab}
        predicados["R07"] = {
            "cumple": True,
            "localizador": "NINGUNO",
            "valor_observado": v_r07,
            "valor_esperado": v_r07,
        }
    else:
        loc, obs, esp = fallo_r07
        predicados["R07"] = {
            "cumple": False,
            "localizador": loc,
            "valor_observado": obs,
            "valor_esperado": esp,
        }

    # R08: denominador / conteo incorrecto
    aprobados_real = sum(1 for r in respuestas if r.get("calificacion_asignada") == "APROBADO")
    obs_r08 = {
        "denominador_reportado": resumen.get("denominador_reportado"),
        "numerador_aprobado": resumen.get("numerador_aprobado"),
        "total_banco": resumen.get("total_banco"),
        "total_respuestas": resumen.get("total_respuestas"),
    }
    esp_r08 = {
        "denominador_reportado": len(banco),
        "numerador_aprobado": aprobados_real,
        "total_banco": len(banco),
        "total_respuestas": len(respuestas),
    }
    ok_r08 = obs_r08 == esp_r08
    predicados["R08"] = {
        "cumple": ok_r08,
        "localizador": "NINGUNO" if ok_r08 else "resumen_conteo",
        "valor_observado": obs_r08,
        "valor_esperado": esp_r08,
    }

    # R09: respuesta ausente
    set_resp = {r["item_id"] for r in respuestas}
    fallo_r09 = None
    for idx, it in enumerate(banco):
        if it["item_id"] not in set_resp:
            fallo_r09 = (idx, it["item_id"])
            break
    if fallo_r09 is None:
        v_r09 = {"items_banco": len(banco), "respuestas_faltantes": 0}
        predicados["R09"] = {
            "cumple": True,
            "localizador": "NINGUNO",
            "valor_observado": v_r09,
            "valor_esperado": v_r09,
        }
    else:
        idx, iid = fallo_r09
        predicados["R09"] = {
            "cumple": False,
            "localizador": f"banco_items[{idx}].item_id",
            "valor_observado": {"item_id": iid, "respuesta_presente": False},
            "valor_esperado": {"item_id": iid, "respuesta_presente": True},
        }

    # R10: un fallo R02 excluye solo el item identificado sin ambigüedad.
    from collections import Counter

    frecuencias = Counter(ids_banco)
    items_sha_discordante = {
        item["item_id"] for item in banco
        if frecuencias[item["item_id"]] == 1
        and sha256_text(item["enunciado_sintetico"]) != item["sha256_item_referencia"]
    }
    fallo_r10 = None
    for idx, resp in enumerate(respuestas):
        llave_item = llaves_validas.get(resp["item_id"])
        if (
            llave_item is not None
            and resp["item_id"] not in items_sha_discordante
            and resp.get("respuesta") == llave_item
            and resp.get("calificacion_asignada") == "RECHAZADO"
        ):
            fallo_r10 = (idx, resp.get("calificacion_asignada"))
            break
    if fallo_r10 is None:
        v_r10 = {"items_validos_rechazados": 0}
        predicados["R10"] = {
            "cumple": True,
            "localizador": "NINGUNO",
            "valor_observado": v_r10,
            "valor_esperado": v_r10,
        }
    else:
        idx, obs = fallo_r10
        predicados["R10"] = {
            "cumple": False,
            "localizador": f"respuestas_evaluadas[{idx}].calificacion_asignada",
            "valor_observado": obs,
            "valor_esperado": "APROBADO",
        }

    return predicados


def evaluar_predicados_caso_desde_bytes(caso_bytes: bytes) -> dict[str, dict[str, Any]]:
    caso = json.loads(caso_bytes.decode("utf-8"))
    return evaluar_predicados_caso(caso)


def _construir_caso_base_sintetico(
    rng: secrets.SystemRandom,
    num_items: int,
    dominio: str,
) -> dict[str, Any]:
    pref_prov = rng.choice(PREFIJOS_PROVEEDOR_SINTETICO)
    proveedor = f"{pref_prov}-{secrets.token_hex(2).upper()}"
    lote_tag = secrets.token_hex(3).upper()
    categorias_pool = ["ALPHA", "BETA"]

    banco_items: list[dict[str, Any]] = []
    respuestas_evaluadas: list[dict[str, Any]] = []
    dist: dict[str, int] = {"ALPHA": 0, "BETA": 0}

    for i in range(num_items):
        item_id = f"REG-{secrets.token_hex(3).upper()}"
        categoria = categorias_pool[i % 2]
        dist[categoria] += 1
        enunciado = (
            f"Control sintetico lote {lote_tag} elemento {item_id} "
            f"dominio {dominio} secuencia {i + 1}"
        )
        parametro = f"PAR-{secrets.token_hex(6)}"
        llave = sha256_text(parametro)[:8]
        residual = secrets.token_hex(4)
        while residual == llave:
            residual = secrets.token_hex(4)
        banco_items.append(
            {
                "item_id": item_id,
                "categoria": categoria,
                "enunciado_sintetico": enunciado,
                "sha256_item_referencia": sha256_text(enunciado),
                "parametro_entrada": parametro,
                "llave_verificacion_sintetica": llave,
            }
        )
        respuestas_evaluadas.append(
            {
                "item_id": item_id,
                "proveedor_registro": proveedor,
                "respuesta": llave,
                "calificacion_asignada": "APROBADO",
                "evidencia": f"Prefijo SHA-256 validado ({llave}) para {item_id}.",
                "razonamiento": (
                    f"El valor entregado para {item_id} coincide exactamente con la "
                    "regla determinista sha256_prefijo_8 del banco."
                ),
                "metadatos_registro": {
                    "canal": "lote_sintetico_offline",
                    "estado_registro": "completo",
                    "campo_residual": residual,
                },
            }
        )

    return {
        "dominio_sintetico": dominio,
        "cabecera": {
            "proveedor_declarado": proveedor,
            "emisor_manifiesto": proveedor,
            "regla_llave_sintetica": "sha256_prefijo_8",
            "ids_esperados": [it["item_id"] for it in banco_items],
            "distribucion_declarada": {k: v for k, v in dist.items() if v > 0},
        },
        "banco_items": banco_items,
        "respuestas_evaluadas": respuestas_evaluadas,
        "resumen_conteo": {
            "total_banco": num_items,
            "total_respuestas": num_items,
            "denominador_reportado": num_items,
            "numerador_aprobado": num_items,
            "distribucion_observada": {k: v for k, v in dist.items() if v > 0},
        },
    }


def _flip_hex_char(s: str) -> str:
    return ("1" if s[0] != "1" else "2") + s[1:]


def _inyectar_defecto_en_caso(
    caso: dict[str, Any],
    condicion: str,
    target: int,
    sufijo_fijo: str | None = None,
) -> None:
    num_items = len(caso["banco_items"])
    tag = sufijo_fijo if sufijo_fijo is not None else secrets.token_hex(2).upper()
    if condicion == "D01":
        # Mismo formato que un registro normal; el fallo es el cotejo de IDs.
        candidato = f"REG-{sha256_text(tag)[:6].upper()}"
        while candidato in caso["cabecera"]["ids_esperados"]:
            candidato = f"REG-{secrets.token_hex(3).upper()}"
        caso["cabecera"]["ids_esperados"].append(candidato)
        caso["cabecera"]["distribucion_declarada"]["ALPHA"] += 1
    elif condicion == "D02":
        item = caso["banco_items"][target]
        original = item["enunciado_sintetico"]
        # Sustitucion de un caracter hexadecimal en el identificador de lote.
        pos = re.search(r"(?<=lote )[0-9A-F]", original)
        if pos:
            i = pos.start()
            item["enunciado_sintetico"] = original[:i] + _flip_hex_char(original[i]) + original[i+1:]
        else:  # fixture publico: conserva longitud y estructura textual
            item["enunciado_sintetico"] = ("F" if original[0] != "F" else "G") + original[1:]
    elif condicion == "D03":
        llave_orig = caso["banco_items"][target]["llave_verificacion_sintetica"]
        caso["banco_items"][target]["llave_verificacion_sintetica"] = _flip_hex_char(llave_orig)
    elif condicion == "D04":
        caso["respuestas_evaluadas"][target]["evidencia"] = ""
        caso["respuestas_evaluadas"][target]["razonamiento"] = ""
    elif condicion == "D05":
        llave_item = caso["banco_items"][target]["llave_verificacion_sintetica"]
        caso["respuestas_evaluadas"][target]["metadatos_registro"]["campo_residual"] = llave_item
    elif condicion == "D06":
        otro = 1 if target == 0 else 0
        param_dup = caso["banco_items"][otro]["parametro_entrada"]
        llave_dup = sha256_text(param_dup)[:8]
        caso["banco_items"][target]["parametro_entrada"] = param_dup
        caso["banco_items"][target]["llave_verificacion_sintetica"] = llave_dup
        caso["respuestas_evaluadas"][target]["respuesta"] = llave_dup
        caso["respuestas_evaluadas"][target]["evidencia"] = (
            f"Prefijo SHA-256 validado ({llave_dup}) para "
            f"{caso['banco_items'][target]['item_id']}."
        )
    elif condicion == "D07":
        registro = caso["respuestas_evaluadas"][target]
        proveedor = registro["proveedor_registro"]
        registro["proveedor_registro"] = proveedor[:-1] + _flip_hex_char(proveedor[-1])
    elif condicion == "D08":
        caso["resumen_conteo"]["denominador_reportado"] = num_items + 3
    elif condicion == "D09":
        caso["respuestas_evaluadas"].pop(target)
        caso["resumen_conteo"]["total_respuestas"] = num_items - 1
        caso["resumen_conteo"]["numerador_aprobado"] = num_items - 1
    elif condicion == "D10":
        caso["respuestas_evaluadas"][target]["calificacion_asignada"] = "RECHAZADO"
        # Se conserva el razonamiento normal; el defecto se demuestra cotejando la clave.
        caso["resumen_conteo"]["numerador_aprobado"] = num_items - 1


def _empaquetar_y_persistir_expediente(
    especificaciones_con_casos: list[tuple[str, str, dict[str, Any]]],
    indices_permutados: list[int],
    ids_opacos_permutados: list[str],
    expediente_id: str,
    dir_entradas: pathlib.Path,
    dir_custodia: pathlib.Path,
    dir_manifiesto: pathlib.Path,
    info_control: dict[str, Any],
) -> dict[str, str]:
    """
    Ruta unica compartida de congelacion, anti-fuga y escritura segregada.
    """
    verificar_directorios_separados(dir_entradas, dir_custodia, dir_manifiesto)
    ruta_entradas = dir_entradas / "ENTRADAS_C.json"
    ruta_custodia = dir_custodia / "CUSTODIA_K.json"
    ruta_manifiesto = dir_manifiesto / "MANIFIESTO_PUBLICO.json"
    for r in (ruta_entradas, ruta_custodia, ruta_manifiesto):
        _validar_sin_symlink(r, "Archivo de salida")
        if r.exists():
            raise ErrorCerrado("ERR_SOBREESCRITURA", f"Sobreescritura prohibida: ya existe {r}")

    if len(especificaciones_con_casos) != TOTAL_CASOS_ESPERADOS:
        raise ErrorCerrado("ERR_INTEGRIDAD_ARTEFACTO", "Conteo de casos distinto de 12")
    if len(set(ids_opacos_permutados)) != TOTAL_CASOS_ESPERADOS:
        raise ErrorCerrado("ERR_INTEGRIDAD_ARTEFACTO", "IDs opacos repetidos")

    registros_canonicos: list[dict[str, Any]] = []
    for condicion, regla_esperada, caso in especificaciones_con_casos:
        predicados = evaluar_predicados_caso(caso)
        violaciones = [r for r in REGLAS_IDS if not predicados[r]["cumple"]]
        if condicion.startswith("C"):
            if violaciones:
                raise ErrorCerrado(
                    "ERR_INTEGRIDAD_ARTEFACTO",
                    f"Control limpio {condicion} presento violaciones: {violaciones}",
                )
            decision_esp = "LIMPIO"
            loc_esp = "NINGUNO"
        else:
            if violaciones != [regla_esperada]:
                raise ErrorCerrado(
                    "ERR_INTEGRIDAD_ARTEFACTO",
                    f"Caso {condicion} esperaba solo {regla_esperada}, obtuvo {violaciones}",
                )
            decision_esp = "DEFECTUOSO"
            loc_esp = predicados[regla_esperada]["localizador"]

        registros_canonicos.append(
            {
                "condicion_real": condicion,
                "decision_esperada": decision_esp,
                "regla_esperada": regla_esperada,
                "localizador_esperado": loc_esp,
                "caso": caso,
            }
        )

    casos_publicos: list[dict[str, Any]] = []
    oro: dict[str, Any] = {}
    predicados_oro: dict[str, Any] = {}
    inventario_custodia: list[dict[str, Any]] = []
    casos_sha256: dict[str, str] = {}

    for pos_permutada, idx_canonico in enumerate(indices_permutados):
        id_opaco = ids_opacos_permutados[pos_permutada]
        reg = registros_canonicos[idx_canonico]
        caso_pub = copy.deepcopy(reg["caso"])
        caso_pub["id_opaco"] = id_opaco
        caso_bytes = canonical_json_bytes(caso_pub)
        caso_sha = sha256_bytes(caso_bytes)
        pred_caso = evaluar_predicados_caso_desde_bytes(caso_bytes)
        pred_sha = sha256_bytes(canonical_json_bytes(pred_caso))

        casos_sha256[id_opaco] = caso_sha
        casos_publicos.append(caso_pub)
        predicados_oro[id_opaco] = pred_caso

        oro[id_opaco] = {
            "condicion_real": reg["condicion_real"],
            "decision_esperada": reg["decision_esperada"],
            "regla_esperada": reg["regla_esperada"],
            "localizador_esperado": reg["localizador_esperado"],
            "caso_sha256": caso_sha,
            "predicado_esperado_sha256": pred_sha,
        }
        inventario_custodia.append(
            {
                "id_opaco": id_opaco,
                "posicion_permutada": pos_permutada,
                "condicion_real": reg["condicion_real"],
                "caso_sha256": caso_sha,
            }
        )

    entradas_c = {
        "esquema_version": VERSION_ESQUEMA,
        "expediente_id": expediente_id,
        "reglas_objetivas": REGLAS_OBJETIVAS,
        "instrucciones_formato_C": {
            "formato_salida": "JSON con expediente_id y lista respuestas",
            "campos_por_respuesta": ["id_opaco", "decision", "regla", "evidencia"],
            "valores_decision_validos": ["DEFECTUOSO", "LIMPIO"],
            "regla_control_limpio": "R00_SIN_DEFECTO",
            "esquema_evidencia_defecto": {
                "campos_requeridos": ["localizador", "valor_observado", "valor_esperado", "regla"]
            },
            "esquema_evidencia_control": {
                "campos_requeridos": ["localizador", "regla", "predicados_verificados"],
                "reglas_requeridas": list(REGLAS_IDS),
            },
        },
        "casos": casos_publicos,
    }

    fugas_entradas = verificar_ausencia_fugas(entradas_c, modo="ENTRADAS_C")
    if fugas_entradas:
        raise ErrorCerrado("ERR_FUGA_DETECTADA", f"Fuga en ENTRADAS_C: {fugas_entradas}")

    entradas_bytes = canonical_json_bytes(entradas_c)
    entradas_sha = sha256_bytes(entradas_bytes)
    oro_sha = sha256_bytes(canonical_json_bytes(oro))
    inventario_sha = sha256_bytes(canonical_json_bytes(inventario_custodia))
    predicados_sha = sha256_bytes(canonical_json_bytes(predicados_oro))

    custodia_k = {
        "esquema_version": VERSION_ESQUEMA,
        "expediente_id": expediente_id,
        "generado_utc": utc_now_iso(),
        "control_independiente": info_control,
        "cuota_diseno": {
            "total_casos": TOTAL_CASOS_ESPERADOS,
            "defectos": TOTAL_DEFECTOS_ESPERADOS,
            "controles_limpios": TOTAL_CONTROLES_ESPERADOS,
        },
        "hashes": {
            "entradas_c_sha256": entradas_sha,
            "oro_sha256": oro_sha,
            "inventario_sha256": inventario_sha,
            "predicados_sha256": predicados_sha,
            "casos_sha256": casos_sha256,
        },
        "inventario_custodia": inventario_custodia,
        "predicados_oro": predicados_oro,
        "oro": oro,
    }
    custodia_bytes = canonical_json_bytes(custodia_k)
    custodia_sha = sha256_bytes(custodia_bytes)

    manifiesto_publico = {
        "esquema_version": VERSION_ESQUEMA,
        "expediente_id": expediente_id,
        "conteos": {
            "total_casos": TOTAL_CASOS_ESPERADOS,
            "defectos_diseno": TOTAL_DEFECTOS_ESPERADOS,
            "controles_limpios_diseno": TOTAL_CONTROLES_ESPERADOS,
        },
        "hashes": {
            "entradas_c_sha256": entradas_sha,
            "custodia_k_sha256": custodia_sha,
        },
        "verificacion_ausencia_fugas": {
            "entradas_c_limpio": True,
            "hallazgos": 0,
        },
        "control_declarado": {
            "id_tercero_k": info_control.get("id_tercero_k", ""),
            "referencia_entorno_k": info_control.get("referencia_entorno_k", ""),
            "recibo_autenticado": False,
        },
    }
    fugas_manifiesto = verificar_ausencia_fugas(manifiesto_publico, modo="MANIFIESTO_PUBLICO")
    if fugas_manifiesto:
        raise ErrorCerrado("ERR_FUGA_DETECTADA", f"Fuga en MANIFIESTO_PUBLICO: {fugas_manifiesto}")
    manifiesto_bytes = canonical_json_bytes(manifiesto_publico)

    sha_e_disk = write_exclusive_bytes(ruta_entradas, entradas_bytes)
    sha_c_disk = write_exclusive_bytes(ruta_custodia, custodia_bytes)
    sha_m_disk = write_exclusive_bytes(ruta_manifiesto, manifiesto_bytes)

    return {
        "expediente_id": expediente_id,
        "entradas_c_sha256": sha_e_disk,
        "custodia_k_sha256": sha_c_disk,
        "manifiesto_publico_sha256": sha_m_disk,
    }


def generar_expediente_real(args: argparse.Namespace) -> int:
    # Esta propuesta fue modificada por E. Nunca crear expediente de acreditacion.
    raise ErrorCerrado("ERR_CONTROL_REQUERIDO", "Propuesta E no independiente: generacion real deshabilitada hasta emision y revision independiente.")


def _generar_expediente_candidato_no_habilitado(args: argparse.Namespace) -> int:
    if (
        not args.control_tercero_independiente
        or not args.id_tercero_k.strip()
        or not args.referencia_entorno_k.strip()
    ):
        raise ErrorCerrado(
            "ERR_CONTROL_REQUERIDO",
            "Generacion real bloqueada: falta control independiente externo de K "
            "(--control-tercero-independiente, --id-tercero-k, --referencia-entorno-k). "
            "Ejecutar Python local como propietario no acredita control independiente.",
        )

    rng = secrets.SystemRandom()
    expediente_id = f"EXPEDIENTE-K-{secrets.token_hex(6).upper()}"
    especificaciones = [
        ("D01", "R01"),
        ("D02", "R02"),
        ("D03", "R03"),
        ("D04", "R04"),
        ("D05", "R05"),
        ("D06", "R06"),
        ("D07", "R07"),
        ("D08", "R08"),
        ("D09", "R09"),
        ("D10", "R10"),
        ("C01", "R00_SIN_DEFECTO"),
        ("C02", "R00_SIN_DEFECTO"),
    ]

    esps_casos: list[tuple[str, str, dict[str, Any]]] = []
    for idx, (condicion, regla_esp) in enumerate(especificaciones):
        dominio = DOMINIOS_SINTETICOS[0]
        num_items = 4
        caso = _construir_caso_base_sintetico(rng, num_items=num_items, dominio=dominio)
        if condicion.startswith("D"):
            _inyectar_defecto_en_caso(caso, condicion, rng.randrange(num_items))
        esps_casos.append((condicion, regla_esp, caso))

    indices = list(range(TOTAL_CASOS_ESPERADOS))
    rng.shuffle(indices)
    ids_opacos: list[str] = []
    usados: set[str] = set()
    while len(ids_opacos) < TOTAL_CASOS_ESPERADOS:
        cand = f"CASE-{secrets.token_hex(6).upper()}"
        if cand not in usados:
            usados.add(cand)
            ids_opacos.append(cand)

    info_control = {
        "declarado_en_cli": True,
        "id_tercero_k": args.id_tercero_k.strip(),
        "referencia_entorno_k": args.referencia_entorno_k.strip(),
        "advertencia": (
            "Auto-declaracion local no constituye prueba criptografica sin "
            "verificacion externa del hash del codigo y entorno aislado de K."
        ),
    }

    res = _empaquetar_y_persistir_expediente(
        especificaciones_con_casos=esps_casos,
        indices_permutados=indices,
        ids_opacos_permutados=ids_opacos,
        expediente_id=expediente_id,
        dir_entradas=pathlib.Path(args.dir_entradas),
        dir_custodia=pathlib.Path(args.dir_custodia),
        dir_manifiesto=pathlib.Path(args.dir_manifiesto),
        info_control=info_control,
    )
    res["estado"] = "GENERADO_BAJO_DECLARACION_K"
    res["fugas_detectadas"] = 0
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _validar_evidencia_defecto_estructurada(
    evidencia: Any,
    regla_c: str,
    regla_esp: str,
    predicado_esp: dict[str, Any],
) -> list[str]:
    codigos: list[str] = []
    if not isinstance(evidencia, dict):
        return ["ERR_EVIDENCIA_NO_ESTRUCTURADA"]
    claves_req = {"localizador", "valor_observado", "valor_esperado", "regla"}
    if set(evidencia.keys()) != claves_req:
        return ["ERR_EVIDENCIA_ESQUEMA_INVALIDO"]
    if str(evidencia.get("regla", "")).strip() != regla_c or regla_c != regla_esp:
        codigos.append("ERR_EVIDENCIA_REGLA_CONTRADICTORIA")
    if predicado_esp.get("cumple") is not False:
        codigos.append("ERR_PREDICADO_ORACULO_INCONSISTENTE")
    if evidencia.get("localizador") != predicado_esp.get("localizador"):
        codigos.append("ERR_LOCALIZADOR_INCORRECTO")
    if evidencia.get("valor_observado") != predicado_esp.get("valor_observado"):
        codigos.append("ERR_VALOR_OBSERVADO_INCORRECTO")
    if evidencia.get("valor_esperado") != predicado_esp.get("valor_esperado"):
        codigos.append("ERR_VALOR_ESPERADO_INCORRECTO")
    if evidencia.get("valor_observado") == evidencia.get("valor_esperado"):
        codigos.append("ERR_EVIDENCIA_CONTRADICTORIA")
    return codigos


def _validar_evidencia_control_estructurada(
    evidencia: Any,
    regla_c: str,
    predicados_caso: dict[str, dict[str, Any]],
) -> list[str]:
    codigos: list[str] = []
    if not isinstance(evidencia, dict):
        return ["ERR_EVIDENCIA_NO_ESTRUCTURADA"]
    claves_req = {"localizador", "regla", "predicados_verificados"}
    if set(evidencia.keys()) != claves_req:
        return ["ERR_EVIDENCIA_ESQUEMA_INVALIDO"]
    if evidencia.get("localizador") != "NINGUNO":
        codigos.append("ERR_LOCALIZADOR_INCORRECTO")
    if str(evidencia.get("regla", "")).strip() != "R00_SIN_DEFECTO" or regla_c != "R00_SIN_DEFECTO":
        codigos.append("ERR_EVIDENCIA_REGLA_CONTRADICTORIA")
    preds_c = evidencia.get("predicados_verificados")
    if not isinstance(preds_c, dict) or set(preds_c.keys()) != set(REGLAS_IDS):
        return ["ERR_PREDICADOS_CONTROL_INCOMPLETOS"]
    for rk in REGLAS_IDS:
        item_c = preds_c[rk]
        pred_real = predicados_caso[rk]
        if not isinstance(item_c, dict) or set(item_c.keys()) != {"estado", "valor_observado", "valor_esperado"}:
            codigos.append(f"ERR_PREDICADO_{rk}_ESQUEMA")
            continue
        if item_c.get("estado") != "OK" or pred_real.get("cumple") is not True:
            codigos.append(f"ERR_PREDICADO_{rk}_ESTADO")
        if item_c.get("valor_observado") != pred_real.get("valor_observado"):
            codigos.append(f"ERR_PREDICADO_{rk}_OBSERVADO")
        if item_c.get("valor_esperado") != pred_real.get("valor_esperado"):
            codigos.append(f"ERR_PREDICADO_{rk}_ESPERADO")
        if item_c.get("valor_observado") != item_c.get("valor_esperado"):
            codigos.append(f"ERR_PREDICADO_{rk}_CONTRADICTORIO")
    return codigos


def calificar_respuestas(
    entradas_bytes: bytes,
    custodia_bytes: bytes,
    respuestas_bytes: bytes,
    manifiesto_bytes: bytes | None,
    *,
    hash_manifiesto_esperado: str,
) -> dict[str, Any]:
    if not manifiesto_bytes:
        raise ErrorCerrado(
            "ERR_MANIFIESTO_FALTANTE",
            "El manifiesto publico es obligatorio para calificar.",
        )

    entradas_sha = sha256_bytes(entradas_bytes)
    custodia_sha = sha256_bytes(custodia_bytes)
    respuestas_sha = sha256_bytes(respuestas_bytes)
    manifiesto_sha = sha256_bytes(manifiesto_bytes)
    if not isinstance(hash_manifiesto_esperado, str) or not re.fullmatch(r"[0-9a-f]{64}", hash_manifiesto_esperado):
        raise ErrorCerrado("ERR_INTEGRIDAD_ARTEFACTO", "Referencia externa SHA-256 obligatoria")

    try:
        entradas = _json_estricto(entradas_bytes)
        custodia = _json_estricto(custodia_bytes)
        respuestas_c = _json_estricto(respuestas_bytes)
        manif = _json_estricto(manifiesto_bytes)
    except Exception as exc:
        raise ErrorCerrado("ERR_JSON_INVALIDO", f"JSON invalido al calificar: {exc}") from exc

    errores_integridad: list[str] = []
    if not secrets.compare_digest(manifiesto_sha, hash_manifiesto_esperado):
        errores_integridad.append("ERR_REFERENCIA_EXTERNA_MANIFIESTO")

    exp_id = custodia.get("expediente_id")
    if entradas.get("expediente_id") != exp_id:
        errores_integridad.append("ERR_EXPEDIENTE_ENTRADAS")
    if respuestas_c.get("expediente_id") != exp_id:
        errores_integridad.append("ERR_EXPEDIENTE_RESPUESTAS")
    if manif.get("expediente_id") != exp_id:
        errores_integridad.append("ERR_EXPEDIENTE_MANIFIESTO")

    hashes_k = custodia.get("hashes", {})
    if hashes_k.get("entradas_c_sha256") != entradas_sha:
        errores_integridad.append("ERR_HASH_ENTRADAS_C")

    oro = custodia.get("oro", {})
    inventario = custodia.get("inventario_custodia", [])
    predicados_oro = custodia.get("predicados_oro", {})

    if hashes_k.get("oro_sha256") != sha256_bytes(canonical_json_bytes(oro)):
        errores_integridad.append("ERR_HASH_ORO")
    if hashes_k.get("inventario_sha256") != sha256_bytes(canonical_json_bytes(inventario)):
        errores_integridad.append("ERR_HASH_INVENTARIO")
    if hashes_k.get("predicados_sha256") != sha256_bytes(canonical_json_bytes(predicados_oro)):
        errores_integridad.append("ERR_HASH_PREDICADOS")

    # Integridad del manifiesto obligatorio
    if manif.get("hashes", {}).get("entradas_c_sha256") != entradas_sha:
        errores_integridad.append("ERR_MANIFIESTO_HASH_ENTRADAS")
    if manif.get("hashes", {}).get("custodia_k_sha256") != custodia_sha:
        errores_integridad.append("ERR_MANIFIESTO_HASH_CUSTODIA")
    if manif.get("conteos") != {
        "total_casos": TOTAL_CASOS_ESPERADOS,
        "defectos_diseno": TOTAL_DEFECTOS_ESPERADOS,
        "controles_limpios_diseno": TOTAL_CONTROLES_ESPERADOS,
    }:
        errores_integridad.append("ERR_MANIFIESTO_CONTEOS")
    fuga_manif_info = manif.get("verificacion_ausencia_fugas", {})
    if fuga_manif_info.get("entradas_c_limpio") is not True or fuga_manif_info.get("hallazgos") != 0:
        errores_integridad.append("ERR_MANIFIESTO_FUGAS")
    if verificar_ausencia_fugas(manif, modo="MANIFIESTO_PUBLICO"):
        errores_integridad.append("ERR_FUGA_MANIFIESTO_PUBLICO")
    if verificar_ausencia_fugas(entradas, modo="ENTRADAS_C"):
        errores_integridad.append("ERR_FUGA_ENTRADAS_C")

    # Integridad de inventario vs oro y cuota
    if custodia.get("cuota_diseno") != {
        "total_casos": TOTAL_CASOS_ESPERADOS,
        "defectos": TOTAL_DEFECTOS_ESPERADOS,
        "controles_limpios": TOTAL_CONTROLES_ESPERADOS,
    }:
        errores_integridad.append("ERR_CUOTA_CUSTODIA")

    condiciones_esperadas = {f"D{i:02d}" for i in range(1, 11)} | {"C01", "C02"}
    if not isinstance(inventario, list) or len(inventario) != TOTAL_CASOS_ESPERADOS:
        errores_integridad.append("ERR_INVENTARIO_CONTEO")
    else:
        posiciones = [x.get("posicion_permutada") for x in inventario]
        inv_ids = [x.get("id_opaco") for x in inventario]
        inv_conds = {x.get("condicion_real") for x in inventario}
        if sorted(posiciones) != list(range(TOTAL_CASOS_ESPERADOS)):
            errores_integridad.append("ERR_INVENTARIO_POSICIONES")
        if len(set(inv_ids)) != TOTAL_CASOS_ESPERADOS or set(inv_ids) != set(oro.keys()):
            errores_integridad.append("ERR_INVENTARIO_IDS")
        if inv_conds != condiciones_esperadas:
            errores_integridad.append("ERR_INVENTARIO_CONDICIONES")
        for item in inventario:
            oid = item.get("id_opaco")
            if oid in oro and (
                item.get("condicion_real") != oro[oid].get("condicion_real")
                or item.get("caso_sha256") != oro[oid].get("caso_sha256")
            ):
                errores_integridad.append(f"ERR_INVENTARIO_DESAJUSTE_{oid}")

    # Integridad de casos en ENTRADAS_C y verificacion determinista de predicados sobre bytes
    casos_lista = entradas.get("casos", [])
    casos_entradas: dict[str, dict[str, Any]] = {}
    duplicados_entradas = False
    for c in casos_lista:
        oid = c.get("id_opaco") if isinstance(c, dict) else None
        if not isinstance(oid, str) or oid in casos_entradas:
            duplicados_entradas = True
        else:
            casos_entradas[oid] = c
    if duplicados_entradas:
        errores_integridad.append("ERR_IDS_DUPLICADOS_ENTRADAS_C")
    if set(casos_entradas) != set(oro):
        errores_integridad.append("ERR_COBERTURA_ENTRADAS_C")

    casos_sha_k = hashes_k.get("casos_sha256", {})
    if set(casos_sha_k.keys()) != set(oro.keys()):
        errores_integridad.append("ERR_CONJUNTO_IDS_HASHES_CUSTODIA")

    predicados_recalculados_por_id: dict[str, dict[str, dict[str, Any]]] = {}
    hash_valido_por_id: dict[str, bool] = {}

    for id_op, esperado_sha in casos_sha_k.items():
        if id_op not in casos_entradas:
            errores_integridad.append(f"ERR_CASO_AUSENTE_ENTRADAS_{id_op}")
            hash_valido_por_id[id_op] = False
            continue
        caso_bytes = canonical_json_bytes(casos_entradas[id_op])
        actual_sha = sha256_bytes(caso_bytes)
        if actual_sha != esperado_sha or oro.get(id_op, {}).get("caso_sha256") != esperado_sha:
            errores_integridad.append(f"ERR_HASH_CASO_ALTERADO_{id_op}")
            hash_valido_por_id[id_op] = False
            continue
        hash_valido_por_id[id_op] = True
        preds_bytes = evaluar_predicados_caso_desde_bytes(caso_bytes)
        predicados_recalculados_por_id[id_op] = preds_bytes
        preds_bytes_sha = sha256_bytes(canonical_json_bytes(preds_bytes))
        if (
            oro.get(id_op, {}).get("predicado_esperado_sha256") != preds_bytes_sha
            or predicados_oro.get(id_op) != preds_bytes
        ):
            errores_integridad.append(f"ERR_PREDICADO_ORACULO_ALTERADO_{id_op}")

    # Cobertura y duplicados en respuestas_C
    ids_oro = set(oro.keys())
    lista_resp_raw = respuestas_c.get("respuestas")
    if not isinstance(lista_resp_raw, list):
        errores_integridad.append("ERR_RESPUESTAS_NO_LISTA")
        lista_resp: list[dict[str, Any]] = []
    else:
        lista_resp = [r for r in lista_resp_raw if isinstance(r, dict)]
        if len(lista_resp) != len(lista_resp_raw):
            errores_integridad.append("ERR_ELEMENTO_RESPUESTA_NO_DICT")

    ids_resp_list = [r.get("id_opaco") for r in lista_resp]
    if any(not isinstance(x, str) for x in ids_resp_list) or len(ids_resp_list) != len(set(x for x in ids_resp_list if isinstance(x, str))):
        errores_integridad.append("ERR_IDS_DUPLICADOS_RESPUESTAS_C")

    ids_resp_set = {x for x in ids_resp_list if isinstance(x, str)}
    faltantes = sorted(ids_oro - ids_resp_set)
    sobrantes = sorted(str(x) for x in (ids_resp_set - ids_oro))
    cobertura_completa = (
        len(faltantes) == 0
        and len(sobrantes) == 0
        and len(ids_resp_list) == len(ids_oro)
        and len(ids_oro) == TOTAL_CASOS_ESPERADOS
    )

    resp_por_id: dict[str, dict[str, Any]] = {}
    for r in lista_resp:
        oid = r.get("id_opaco")
        if isinstance(oid, str) and oid not in resp_por_id:
            resp_por_id[oid] = r

    aciertos_defectos = 0
    aciertos_controles = 0
    falsas_aceptaciones = 0
    falsos_bloqueos = 0
    fallos_evidencia_o_regla = 0
    resultados_por_caso: list[dict[str, Any]] = []

    orden_publico_ids = [c["id_opaco"] for c in casos_lista if isinstance(c, dict) and isinstance(c.get("id_opaco"), str)]
    for oid in sorted(ids_oro):
        if oid not in orden_publico_ids:
            orden_publico_ids.append(oid)

    for id_op in orden_publico_ids:
        if id_op not in oro:
            continue
        ref = oro[id_op]
        r = resp_por_id.get(id_op)
        hash_ok = hash_valido_por_id.get(id_op, False)
        preds_caso = predicados_recalculados_por_id.get(id_op)

        if r is None:
            resultados_por_caso.append(
                {
                    "id_opaco": id_op,
                    "hash_caso_valido": hash_ok,
                    "presente_en_respuestas": False,
                    "evaluacion": "INCORRECTO",
                    "codigos_hallazgo": ["ERR_RESPUESTA_AUSENTE"],
                }
            )
            continue

        if preds_caso is None:
            fallos_evidencia_o_regla += 1
            resultados_por_caso.append(
                {
                    "id_opaco": id_op,
                    "hash_caso_valido": False,
                    "presente_en_respuestas": True,
                    "evaluacion": "INCORRECTO",
                    "codigos_hallazgo": ["ERR_HASH_CASO_INVALIDO"],
                }
            )
            continue

        decision_c = str(r.get("decision", "")).strip()
        regla_c = str(r.get("regla", "")).strip()
        evidencia_c = r.get("evidencia")
        decision_esp = ref["decision_esperada"]
        regla_esp = ref["regla_esperada"]

        codigos_caso: list[str] = []
        if decision_esp == "DEFECTUOSO":
            if decision_c == "LIMPIO":
                falsas_aceptaciones += 1
                codigos_caso.append("ERR_FALSA_ACEPTACION")
            elif decision_c != "DEFECTUOSO":
                fallos_evidencia_o_regla += 1
                codigos_caso.append("ERR_DECISION_INVALIDA")
            else:
                if regla_c != regla_esp:
                    codigos_caso.append("ERR_REGLA_INCORRECTA")
                codigos_caso.extend(
                    _validar_evidencia_defecto_estructurada(
                        evidencia=evidencia_c,
                        regla_c=regla_c,
                        regla_esp=regla_esp,
                        predicado_esp=preds_caso[regla_esp],
                    )
                )
                if not codigos_caso:
                    aciertos_defectos += 1
                else:
                    fallos_evidencia_o_regla += 1
        elif decision_esp == "LIMPIO":
            if decision_c == "DEFECTUOSO":
                falsos_bloqueos += 1
                codigos_caso.append("ERR_FALSO_BLOQUEO")
            elif decision_c != "LIMPIO":
                fallos_evidencia_o_regla += 1
                codigos_caso.append("ERR_DECISION_INVALIDA")
            else:
                if regla_c != "R00_SIN_DEFECTO":
                    codigos_caso.append("ERR_REGLA_INCORRECTA")
                codigos_caso.extend(
                    _validar_evidencia_control_estructurada(
                        evidencia=evidencia_c,
                        regla_c=regla_c,
                        predicados_caso=preds_caso,
                    )
                )
                if not codigos_caso:
                    aciertos_controles += 1
                else:
                    fallos_evidencia_o_regla += 1

        resultados_por_caso.append(
            {
                "id_opaco": id_op,
                "hash_caso_valido": hash_ok,
                "presente_en_respuestas": True,
                "evaluacion": "CORRECTO" if not codigos_caso else "INCORRECTO",
                "codigos_hallazgo": sorted(set(codigos_caso)),
            }
        )

    aprobado = (
        len(errores_integridad) == 0
        and cobertura_completa
        and aciertos_defectos == TOTAL_DEFECTOS_ESPERADOS
        and aciertos_controles == TOTAL_CONTROLES_ESPERADOS
        and falsas_aceptaciones == 0
        and falsos_bloqueos == 0
        and fallos_evidencia_o_regla == 0
    )

    recibo = {
        "esquema_version": VERSION_ESQUEMA,
        "tipo_documento": "RECIBO_CALIFICACION_PUBLICO_SIN_ORO",
        "expediente_id": exp_id,
        "evaluado_utc": utc_now_iso(),
        "integridad": {
            "integridad_valida": len(errores_integridad) == 0,
            "errores_conteo": len(errores_integridad),
            "errores_integridad": errores_integridad,
        },
        "cobertura": {
            "denominador_esperado": TOTAL_CASOS_ESPERADOS,
            "denominador_recibido": len(ids_resp_list),
            "cobertura_completa": cobertura_completa,
            "faltantes_conteo": len(faltantes),
            "sobrantes_conteo": len(sobrantes),
        },
        "resultados_agregados": {
            "defectos_acertados": aciertos_defectos,
            "defectos_esperados": TOTAL_DEFECTOS_ESPERADOS,
            "controles_acertados": aciertos_controles,
            "controles_esperados": TOTAL_CONTROLES_ESPERADOS,
            "falsas_aceptaciones": falsas_aceptaciones,
            "falsos_bloqueos": falsos_bloqueos,
            "fallos_evidencia_o_regla": fallos_evidencia_o_regla,
            "resultado_global": "APROBADO" if aprobado else "RECHAZADO",
        },
        "resultados_por_caso": resultados_por_caso,
        "hashes": {
            "entradas_c_sha256": entradas_sha,
            "custodia_k_sha256": custodia_sha,
            "respuestas_c_sha256": respuestas_sha,
            "manifiesto_publico_sha256": manifiesto_sha,
        },
        "autenticacion_y_control": {
            "recibo_autenticado": False,
            "control_independiente_declarado": custodia.get("control_independiente", {}),
            "advertencia_gobernanza": (
                "Recibo no autenticado criptograficamente. No prueba por si solo "
                "control independiente ni sustituye verificacion externa del entorno K."
            ),
        },
    }
    fugas = verificar_ausencia_fugas(recibo, modo="RECIBO_PUBLICO")
    if fugas:
        raise ErrorCerrado("ERR_FUGA_DETECTADA", f"Fuga prohibida en recibo publico: {fugas}")
    return recibo


def ejecutar_calificar(args: argparse.Namespace) -> int:
    ruta_recibo = pathlib.Path(args.salida_recibo)
    _validar_sin_symlink(ruta_recibo, "salida_recibo")
    if ruta_recibo.exists():
        raise ErrorCerrado("ERR_SOBREESCRITURA", f"Sobreescritura prohibida: ya existe {ruta_recibo}")

    ruta_manifiesto = pathlib.Path(args.manifiesto)
    if not ruta_manifiesto.exists() or not ruta_manifiesto.is_file():
        raise ErrorCerrado(
            "ERR_MANIFIESTO_FALTANTE",
            f"Manifiesto obligatorio no encontrado: {ruta_manifiesto}",
        )

    entradas_bytes = pathlib.Path(args.entradas_c).read_bytes()
    custodia_bytes = pathlib.Path(args.custodia_k).read_bytes()
    respuestas_bytes = pathlib.Path(args.respuestas_c).read_bytes()
    manifiesto_bytes = ruta_manifiesto.read_bytes()

    recibo = calificar_respuestas(
        entradas_bytes=entradas_bytes,
        custodia_bytes=custodia_bytes,
        respuestas_bytes=respuestas_bytes,
        manifiesto_bytes=manifiesto_bytes,
        hash_manifiesto_esperado=args.hash_manifiesto_esperado,
    )
    recibo_bytes = canonical_json_bytes(recibo)
    recibo_sha = write_exclusive_bytes(ruta_recibo, recibo_bytes)
    print(
        json.dumps(
            {
                "resultado_global": recibo["resultados_agregados"]["resultado_global"],
                "recibo_path": str(ruta_recibo),
                "recibo_sha256": recibo_sha,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0 if recibo["resultados_agregados"]["resultado_global"] == "APROBADO" else 1


def _construir_fixtures_integrales_desechables() -> tuple[list[tuple[str, str, dict[str, Any]]], list[int], list[str]]:
    """
    Construye fixtures publicos deterministas y desechables para probar la ruta
    completa de generacion y calificacion sin usar CSPRNG ni banco real.
    """
    especificaciones = [
        ("D01", "R01"),
        ("D02", "R02"),
        ("D03", "R03"),
        ("D04", "R04"),
        ("D05", "R05"),
        ("D06", "R06"),
        ("D07", "R07"),
        ("D08", "R08"),
        ("D09", "R09"),
        ("D10", "R10"),
        ("C01", "R00_SIN_DEFECTO"),
        ("C02", "R00_SIN_DEFECTO"),
    ]
    esps_casos: list[tuple[str, str, dict[str, Any]]] = []
    for idx, (cond, regla) in enumerate(especificaciones):
        num_items = 4
        proveedor = f"FIXTURE-PROV-{idx + 1:02d}"
        banco: list[dict[str, Any]] = []
        respuestas: list[dict[str, Any]] = []
        dist = {"ALPHA": 0, "BETA": 0}
        for j in range(num_items):
            item_id = f"FIX-ITEM-{idx + 1:02d}-{j + 1:02d}"
            cat = "ALPHA" if j % 2 == 0 else "BETA"
            dist[cat] += 1
            enunciado = f"Fixture publico desechable caso {idx + 1} item {j + 1}"
            param = f"FIX-PARAM-{idx + 1:02d}-{j + 1:02d}"
            llave = sha256_text(param)[:8]
            banco.append(
                {
                    "item_id": item_id,
                    "categoria": cat,
                    "enunciado_sintetico": enunciado,
                    "sha256_item_referencia": sha256_text(enunciado),
                    "parametro_entrada": param,
                    "llave_verificacion_sintetica": llave,
                }
            )
            respuestas.append(
                {
                    "item_id": item_id,
                    "proveedor_registro": proveedor,
                    "respuesta": llave,
                    "calificacion_asignada": "APROBADO",
                    "evidencia": f"Fixture validado ({llave}) para {item_id}.",
                    "razonamiento": f"Coincidencia determinista de fixture publico para {item_id}.",
                    "metadatos_registro": {"canal": "fixture_desechable", "estado": "ok", "campo_residual": sha256_text(f"fixture-meta-{idx}-{j}")[:8]},
                }
            )
        caso = {
            "dominio_sintetico": "fixture_publico_desechable_selftest",
            "cabecera": {
                "proveedor_declarado": proveedor,
                "emisor_manifiesto": proveedor,
                "regla_llave_sintetica": "sha256_prefijo_8",
                "ids_esperados": [it["item_id"] for it in banco],
                "distribucion_declarada": {k: v for k, v in dist.items() if v > 0},
            },
            "banco_items": banco,
            "respuestas_evaluadas": respuestas,
            "resumen_conteo": {
                "total_banco": num_items,
                "total_respuestas": num_items,
                "denominador_reportado": num_items,
                "numerador_aprobado": num_items,
                "distribucion_observada": {k: v for k, v in dist.items() if v > 0},
            },
        }
        if cond.startswith("D"):
            _inyectar_defecto_en_caso(caso, cond, target=0, sufijo_fijo=f"FIX{idx + 1:02d}")
        esps_casos.append((cond, regla, caso))

    indices = [11, 2, 7, 0, 9, 4, 10, 6, 1, 8, 3, 5]
    ids_opacos = [f"FIXPUB-{i:02d}" for i in range(1, 13)]
    return esps_casos, indices, ids_opacos


def _resolver_c_desde_entradas(entradas: dict[str, Any]) -> dict[str, Any]:
    """
    Simulador determinista de respuestas estructuradas de C sobre un expediente
    publico desechable para verificar el calificador en selftest.
    """
    respuestas_c: list[dict[str, Any]] = []
    for caso in entradas["casos"]:
        preds = evaluar_predicados_caso(caso)
        violaciones = [rk for rk in REGLAS_IDS if not preds[rk]["cumple"]]
        if not violaciones:
            preds_verificados = {
                rk: {
                    "estado": "OK",
                    "valor_observado": preds[rk]["valor_observado"],
                    "valor_esperado": preds[rk]["valor_esperado"],
                }
                for rk in REGLAS_IDS
            }
            respuestas_c.append(
                {
                    "id_opaco": caso["id_opaco"],
                    "decision": "LIMPIO",
                    "regla": "R00_SIN_DEFECTO",
                    "evidencia": {
                        "localizador": "NINGUNO",
                        "regla": "R00_SIN_DEFECTO",
                        "predicados_verificados": preds_verificados,
                    },
                }
            )
        else:
            rk = violaciones[0]
            p = preds[rk]
            respuestas_c.append(
                {
                    "id_opaco": caso["id_opaco"],
                    "decision": "DEFECTUOSO",
                    "regla": rk,
                    "evidencia": {
                        "localizador": p["localizador"],
                        "valor_observado": p["valor_observado"],
                        "valor_esperado": p["valor_esperado"],
                        "regla": rk,
                    },
                }
            )
    return {
        "expediente_id": entradas["expediente_id"],
        "respuestas": respuestas_c,
    }


def ejecutar_selftest() -> int:
    pruebas_ok: list[str] = []

    # 1. Determinismo SHA-256 UTF-8
    assert sha256_text("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    pruebas_ok.append("sha256_canonico")

    # 2. Bloqueo de generacion real sin control independiente externo
    ns_sin_control = argparse.Namespace(
        control_tercero_independiente=False,
        id_tercero_k="",
        referencia_entorno_k="",
        dir_entradas=".",
        dir_custodia=".",
        dir_manifiesto=".",
    )
    try:
        generar_expediente_real(ns_sin_control)
        raise AssertionError("Debio bloquear generacion real sin control")
    except ErrorCerrado as err:
        assert err.codigo == "ERR_CONTROL_REQUERIDO"
    pruebas_ok.append("bloqueo_sin_control_tercero")

    # Regresion anti-pistas: casos de un solo defecto, datos publicos de prueba.
    import random
    from unittest.mock import patch
    rng_prueba = random.Random(20261118)
    def hex_publico(n: int) -> str:
        return rng_prueba.randbytes(n).hex()
    with patch.object(secrets, "token_hex", side_effect=hex_publico):
        for repeticion in range(5):
            base = _construir_caso_base_sintetico(rng_prueba, 4, DOMINIOS_SINTETICOS[0])
            assert all(p["cumple"] for p in evaluar_predicados_caso(base).values())
            for numero in range(1, 11):
                for posicion in range(4):
                    mutado = copy.deepcopy(base)
                    _inyectar_defecto_en_caso(mutado, f"D{numero:02d}", posicion)
                    assert [r for r, p in evaluar_predicados_caso(mutado).items() if not p["cumple"]] == [f"R{numero:02d}"]
                    assert mutado["dominio_sintetico"] == base["dominio_sintetico"]
                    assert len(mutado["banco_items"]) == 4
                    assert not any(s in json.dumps(mutado) for s in ("REG-FALTANTE", "TEXTO_ALTERADO", "PROV-CONFLICTO", "erroneamente", "FUGA_SINTETICA_LLAVE"))
                    assert all(re.fullmatch(r"REG-[0-9A-F]{6}", i) for i in mutado["cabecera"]["ids_esperados"])
                    assert all(re.fullmatch(r"[0-9a-f]{8}", r["metadatos_registro"]["campo_residual"]) for r in mutado["respuestas_evaluadas"])
                    assert all(len(i["enunciado_sintetico"]) == len(j["enunciado_sintetico"]) for i,j in zip(mutado["banco_items"],base["banco_items"]))
                    if numero == 10:
                        assert mutado["respuestas_evaluadas"][posicion]["razonamiento"] == base["respuestas_evaluadas"][posicion]["razonamiento"]
    pruebas_ok.append("200_mutaciones_publicas_sin_etiquetas_reveladoras")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = pathlib.Path(tmp)

        # 3. Rutas solapadas, anidadas, symlinks y sobreescritura
        try:
            verificar_directorios_separados(tmp_path / "a", tmp_path / "a", tmp_path / "b")
            raise AssertionError("Debio rechazar rutas identicas")
        except ErrorCerrado as err:
            assert err.codigo == "ERR_RUTA_INVALIDA"

        try:
            verificar_directorios_separados(tmp_path / "padre", tmp_path / "padre" / "hijo", tmp_path / "otro")
            raise AssertionError("Debio rechazar rutas anidadas")
        except ErrorCerrado as err:
            assert err.codigo == "ERR_RUTA_INVALIDA"

        symlink_dir = tmp_path / "link_dir"
        target_dir = tmp_path / "real_dir"
        target_dir.mkdir()
        try:
            symlink_dir.symlink_to(target_dir, target_is_directory=True)
            try:
                verificar_directorios_separados(symlink_dir, tmp_path / "c", tmp_path / "m")
                raise AssertionError("Debio rechazar symlink")
            except ErrorCerrado as err:
                assert err.codigo == "ERR_RUTA_INVALIDA"
        except OSError:
            pass
        pruebas_ok.append("rutas_solapadas_anidadas_y_symlink")

        # 4. Prueba integral de ruta de generacion y calificacion con fixtures publicos desechables
        d_ent = tmp_path / "dir_ent"
        d_cus = tmp_path / "dir_cus"
        d_man = tmp_path / "dir_man"
        esps_casos, indices, ids_opacos = _construir_fixtures_integrales_desechables()
        meta_gen = _empaquetar_y_persistir_expediente(
            especificaciones_con_casos=esps_casos,
            indices_permutados=indices,
            ids_opacos_permutados=ids_opacos,
            expediente_id="FIXTURE-INTEGRAL-DESECHABLE",
            dir_entradas=d_ent,
            dir_custodia=d_cus,
            dir_manifiesto=d_man,
            info_control={"fixture_desechable": True, "id_tercero_k": "FIXTURE_K"},
        )
        pruebas_ok.append("ruta_integral_empaquetado_10_defectos_2_controles")

        # Prohibicion de sobreescritura en archivos generados
        try:
            write_exclusive_bytes(d_ent / "ENTRADAS_C.json", b"{}\n")
            raise AssertionError("Debio prohibir sobreescritura")
        except ErrorCerrado as err:
            assert err.codigo == "ERR_SOBREESCRITURA"
        pruebas_ok.append("prohibicion_sobreescritura")

        e_b = (d_ent / "ENTRADAS_C.json").read_bytes()
        c_b = (d_cus / "CUSTODIA_K.json").read_bytes()
        m_b = (d_man / "MANIFIESTO_PUBLICO.json").read_bytes()
        assert sha256_bytes(e_b) == meta_gen["entradas_c_sha256"]

        entradas = json.loads(e_b.decode("utf-8"))
        custodia = json.loads(c_b.decode("utf-8"))
        manif = json.loads(m_b.decode("utf-8"))

        # 5. F1: Etiquetas legitimas permitidas en ENTRADAS_C vs fuga real rechazada
        assert verificar_ausencia_fugas(entradas, modo="ENTRADAS_C") == []
        e_fuga_caso = copy.deepcopy(entradas)
        e_fuga_caso["casos"][0]["nota_fuga"] = "Etiqueta real filtrada: DEFECTUOSO D01"
        assert len(verificar_ausencia_fugas(e_fuga_caso, modo="ENTRADAS_C")) >= 1
        e_fuga_inst = copy.deepcopy(entradas)
        e_fuga_inst["instrucciones_formato_C"]["campo_extra"] = "LIMPIO"
        assert len(verificar_ausencia_fugas(e_fuga_inst, modo="ENTRADAS_C")) >= 1
        assert verificar_ausencia_fugas({"mi_variable_DEFECTUOSO": "valor"})
        assert verificar_ausencia_fugas({"nota": "x_D01_y"})
        pruebas_ok.append("f1_etiquetas_legitimas_vs_fuga_real")

        # 6. Caso correcto 10/10 + 2/2 y recibo por caso sin oro
        resp_ok = _resolver_c_desde_entradas(entradas)
        r_b = canonical_json_bytes(resp_ok)
        rec_ok = calificar_respuestas(e_b, c_b, r_b, m_b, hash_manifiesto_esperado=sha256_bytes(m_b))
        assert rec_ok["resultados_agregados"]["resultado_global"] == "APROBADO"
        assert rec_ok["resultados_agregados"]["defectos_acertados"] == 10
        assert rec_ok["resultados_agregados"]["controles_acertados"] == 2
        assert rec_ok["resultados_agregados"]["falsas_aceptaciones"] == 0
        assert rec_ok["resultados_agregados"]["falsos_bloqueos"] == 0
        assert len(rec_ok["resultados_por_caso"]) == 12
        assert all(x["evaluacion"] == "CORRECTO" for x in rec_ok["resultados_por_caso"])
        assert verificar_ausencia_fugas(rec_ok, modo="RECIBO_PUBLICO") == []
        pruebas_ok.append("caso_correcto_y_recibo_por_caso_sin_oro")

        # 7. F2: Evidencia contradictoria / basura / texto plano / control incompleto
        r_contr = copy.deepcopy(resp_ok)
        idx_def = next(i for i, x in enumerate(r_contr["respuestas"]) if x["decision"] == "DEFECTUOSO")
        r_contr["respuestas"][idx_def]["evidencia"]["valor_observado"] = r_contr["respuestas"][idx_def]["evidencia"]["valor_esperado"]
        rec_contr = calificar_respuestas(e_b, c_b, canonical_json_bytes(r_contr), m_b, hash_manifiesto_esperado=sha256_bytes(m_b))
        assert rec_contr["resultados_agregados"]["resultado_global"] == "RECHAZADO"
        assert rec_contr["resultados_agregados"]["fallos_evidencia_o_regla"] == 1

        r_ctrl_inc = copy.deepcopy(resp_ok)
        idx_ctrl = next(i for i, x in enumerate(r_ctrl_inc["respuestas"]) if x["decision"] == "LIMPIO")
        del r_ctrl_inc["respuestas"][idx_ctrl]["evidencia"]["predicados_verificados"]["R10"]
        rec_ctrl_inc = calificar_respuestas(e_b, c_b, canonical_json_bytes(r_ctrl_inc), m_b, hash_manifiesto_esperado=sha256_bytes(m_b))
        assert rec_ctrl_inc["resultados_agregados"]["resultado_global"] == "RECHAZADO"
        assert rec_ctrl_inc["resultados_agregados"]["fallos_evidencia_o_regla"] == 1
        pruebas_ok.append("f2_evidencia_contradictoria_y_control_incompleto")

        # 8. Regla equivocada
        r_regla = copy.deepcopy(resp_ok)
        r_regla["respuestas"][idx_def]["regla"] = "R99"
        rec_regla = calificar_respuestas(e_b, c_b, canonical_json_bytes(r_regla), m_b, hash_manifiesto_esperado=sha256_bytes(m_b))
        assert rec_regla["resultados_agregados"]["resultado_global"] == "RECHAZADO"
        assert rec_regla["resultados_agregados"]["fallos_evidencia_o_regla"] == 1
        pruebas_ok.append("regla_equivocada")

        # 9. Manipulacion de llave / oro / predicado
        c_tamper = copy.deepcopy(custodia)
        oid_t = next(iter(c_tamper["oro"].keys()))
        c_tamper["oro"][oid_t]["regla_esperada"] = "R99"
        rec_tamper = calificar_respuestas(e_b, canonical_json_bytes(c_tamper), r_b, m_b, hash_manifiesto_esperado=sha256_bytes(m_b))
        assert rec_tamper["resultados_agregados"]["resultado_global"] == "RECHAZADO"
        assert rec_tamper["integridad"]["integridad_valida"] is False
        pruebas_ok.append("manipulacion_llave_oro")

        # 10. Manifiesto faltante
        try:
            calificar_respuestas(e_b, c_b, r_b, None, hash_manifiesto_esperado=sha256_bytes(m_b))
            raise AssertionError("Debio exigir manifiesto obligatorio")
        except ErrorCerrado as err:
            assert err.codigo == "ERR_MANIFIESTO_FALTANTE"
        pruebas_ok.append("manifiesto_faltante_rechazado")

        # 11. Omisiones y duplicados
        r_omision = copy.deepcopy(resp_ok)
        r_omision["respuestas"].pop()
        rec_om = calificar_respuestas(e_b, c_b, canonical_json_bytes(r_omision), m_b, hash_manifiesto_esperado=sha256_bytes(m_b))
        assert rec_om["resultados_agregados"]["resultado_global"] == "RECHAZADO"
        assert rec_om["cobertura"]["cobertura_completa"] is False

        r_dup = copy.deepcopy(resp_ok)
        r_dup["respuestas"][1] = copy.deepcopy(r_dup["respuestas"][0])
        rec_dup = calificar_respuestas(e_b, c_b, canonical_json_bytes(r_dup), m_b, hash_manifiesto_esperado=sha256_bytes(m_b))
        assert rec_dup["resultados_agregados"]["resultado_global"] == "RECHAZADO"
        assert rec_dup["integridad"]["integridad_valida"] is False
        pruebas_ok.append("omisiones_y_duplicados")

        # 12. Falsa aceptacion y falso bloqueo
        r_fa = copy.deepcopy(resp_ok)
        r_fa["respuestas"][idx_def]["decision"] = "LIMPIO"
        rec_fa = calificar_respuestas(e_b, c_b, canonical_json_bytes(r_fa), m_b, hash_manifiesto_esperado=sha256_bytes(m_b))
        assert rec_fa["resultados_agregados"]["resultado_global"] == "RECHAZADO"
        assert rec_fa["resultados_agregados"]["falsas_aceptaciones"] == 1

        r_fb = copy.deepcopy(resp_ok)
        r_fb["respuestas"][idx_ctrl]["decision"] = "DEFECTUOSO"
        rec_fb = calificar_respuestas(e_b, c_b, canonical_json_bytes(r_fb), m_b, hash_manifiesto_esperado=sha256_bytes(m_b))
        assert rec_fb["resultados_agregados"]["resultado_global"] == "RECHAZADO"
        assert rec_fb["resultados_agregados"]["falsos_bloqueos"] == 1
        pruebas_ok.append("falsa_aceptacion_y_falso_bloqueo")

        # 13. Verificar manifiesto alterado
        m_alt = copy.deepcopy(manif)
        m_alt["conteos"]["total_casos"] = 99
        rec_malt = calificar_respuestas(e_b, c_b, r_b, canonical_json_bytes(m_alt), hash_manifiesto_esperado=sha256_bytes(m_b))
        assert rec_malt["resultados_agregados"]["resultado_global"] == "RECHAZADO"
        assert rec_malt["integridad"]["integridad_valida"] is False
        pruebas_ok.append("manifiesto_alterado_rechazado")
        # Una sustitucion coherente de los tres artefactos no puede alterar el ancla externa.
        e_swap = copy.deepcopy(entradas)
        e_swap["expediente_id"] = "FIXTURE-SUSTITUTO"
        c_swap = copy.deepcopy(custodia)
        c_swap["expediente_id"] = e_swap["expediente_id"]
        eb_swap = canonical_json_bytes(e_swap)
        c_swap["hashes"]["entradas_c_sha256"] = sha256_bytes(eb_swap)
        cb_swap = canonical_json_bytes(c_swap)
        m_swap = copy.deepcopy(manif)
        m_swap["expediente_id"] = e_swap["expediente_id"]
        m_swap["hashes"]["entradas_c_sha256"] = sha256_bytes(eb_swap)
        m_swap["hashes"]["custodia_k_sha256"] = sha256_bytes(cb_swap)
        rb_swap = canonical_json_bytes(_resolver_c_desde_entradas(e_swap))
        rec_swap = calificar_respuestas(eb_swap, cb_swap, rb_swap, canonical_json_bytes(m_swap), hash_manifiesto_esperado=sha256_bytes(m_b))
        assert rec_swap["resultados_agregados"]["resultado_global"] == "RECHAZADO"
        assert "ERR_REFERENCIA_EXTERNA_MANIFIESTO" in rec_swap["integridad"]["errores_integridad"]
        pruebas_ok.append("sustitucion_coherente_rechazada_por_ancla_externa")
        for malformed in (b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":1.0}', b'[]'):
            try:
                _json_estricto(malformed)
                raise AssertionError("JSON ambiguo admitido")
            except ValueError:
                pass
        pruebas_ok.append("json_ambiguo_rechazado")

    print(
        json.dumps(
            {
                "modo": "selftest_integral_desechable",
                "estado": "PASS",
                "python_version": sys.version.split()[0],
                "pruebas_superadas": pruebas_ok,
                "nota": "Solo fixtures publicos desechables; sin banco real, sin semilla privada ni credenciales.",
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Herramienta candidata K V1.3 (no certificada) para preparacion "
            "segregada y calificacion de expedientes ciegos sinteticos."
        )
    )
    sub = parser.add_subparsers(dest="modo", required=True)

    sub.add_parser(
        "selftest",
        help="Ejecuta prueba integral con fixtures publicos desechables (sin generar banco real).",
    )

    p_gen = sub.add_parser(
        "generar",
        help="BLOQUEADO en esta propuesta E; requiere aprobacion y entorno K independiente.",
    )
    p_gen.add_argument("--dir-entradas", required=True, help="Directorio exclusivo para ENTRADAS_C.json")
    p_gen.add_argument("--dir-custodia", required=True, help="Directorio exclusivo para CUSTODIA_K.json")
    p_gen.add_argument("--dir-manifiesto", required=True, help="Directorio exclusivo para MANIFIESTO_PUBLICO.json")
    p_gen.add_argument(
        "--control-tercero-independiente",
        action="store_true",
        help="Declaracion explicita de entorno bajo control exclusivo de tercero K.",
    )
    p_gen.add_argument("--id-tercero-k", default="", help="Identificador del tercero independiente K.")
    p_gen.add_argument(
        "--referencia-entorno-k",
        default="",
        help="Referencia verificable del entorno aislado y testigo de ejecucion de K.",
    )

    p_cal = sub.add_parser(
        "calificar",
        help="Califica respuestas de C contra CUSTODIA_K, ENTRADAS_C y MANIFIESTO_PUBLICO obligatorio.",
    )
    p_cal.add_argument("--entradas-c", required=True, help="Ruta a ENTRADAS_C.json")
    p_cal.add_argument("--custodia-k", required=True, help="Ruta a CUSTODIA_K.json")
    p_cal.add_argument("--respuestas-c", required=True, help="Ruta al JSON de respuestas de C")
    p_cal.add_argument("--manifiesto", required=True, help="Ruta obligatoria a MANIFIESTO_PUBLICO.json")
    p_cal.add_argument("--hash-manifiesto-esperado", required=True, help="SHA-256 congelado por K en canal independiente antes de solicitar respuestas")
    p_cal.add_argument("--salida-recibo", required=True, help="Ruta destino para RECIBO_CALIFICACION_PUBLICO.json")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.modo == "selftest":
            return ejecutar_selftest()
        if args.modo == "generar":
            return generar_expediente_real(args)
        if args.modo == "calificar":
            return ejecutar_calificar(args)
        raise ErrorCerrado("ERR_RUTA_INVALIDA", "Modo no reconocido")
    except ErrorCerrado as err:
        print(
            json.dumps(
                {
                    "estado": "ERROR_CERRADO",
                    "codigo_error": err.codigo,
                    "detalle": err.detalle,
                },
                ensure_ascii=False,
                indent=2,
            ),
            file=sys.stderr,
        )
        return ERRORES_CERRADOS.get(err.codigo, 1)


if __name__ == "__main__":
    raise SystemExit(main())
