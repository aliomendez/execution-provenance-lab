"""C candidato para predicados objetivos de B12. Lee JSON de stdin y responde por stdout."""

from collections import Counter
from hashlib import sha256
import json
import sys


def digest(text):
    return sha256(text.encode("utf-8")).hexdigest()


def pair(observed, expected, location):
    return {
        "valor_observado": observed,
        "valor_esperado": expected,
        "localizador": "NINGUNO" if observed == expected else location,
    }


def first_mismatch(checks, clean):
    for observed, expected, location in checks:
        if observed != expected:
            return pair(observed, expected, location)
    return pair(clean, clean, "NINGUNO")


def length(value):
    return len(value.strip()) if isinstance(value, str) else 0


def duplicates(items, field, collection):
    seen = {}
    label = "parametro_duplicado" if field == "parametro_entrada" else "item_id_duplicado"
    for index, row in enumerate(items):
        value = row[field]
        if value in seen:
            yield {"indices": [seen[value], index], label: value}, "PARAMETROS_Y_IDS_UNICOS", f"{collection}[{index}].{field}"
            return
        seen[value] = index


def predicates(case):
    header, bank, rows, summary = (case[key] for key in ("cabecera", "banco_items", "respuestas_evaluadas", "resumen_conteo"))
    link_ids = Counter(item["item_id"] for item in bank)
    answer_ids = {row["item_id"] for row in rows}
    hashes = [digest(item["enunciado_sintetico"]) for item in bank]
    keys = [digest(item["parametro_entrada"])[:8] for item in bank]
    keys_by_id = {item["item_id"]: key for item, key in zip(bank, keys, strict=True)}
    damaged_unique_ids = {item["item_id"] for item, expected in zip(bank, hashes, strict=True)
                          if link_ids[item["item_id"]] == 1 and item["sha256_item_referencia"] != expected}
    provider = header["proveedor_declarado"]
    approved = sum(row.get("calificacion_asignada") == "APROBADO" for row in rows)
    counts = {"denominador_reportado": len(bank), "numerador_aprobado": approved,
              "total_banco": len(bank), "total_respuestas": len(rows)}

    evidence_gaps = []
    metadata_leaks = []
    for index, row in enumerate(rows):
        ev, reason = length(row.get("evidencia")), length(row.get("razonamiento"))
        if row.get("calificacion_asignada") and (ev == 0 or reason < 10):
            evidence_gaps.append(({"evidencia_len": ev, "razonamiento_len": reason},
                                  {"evidencia_min_len": 1, "razonamiento_min_len": 10},
                                  f"respuestas_evaluadas[{index}].evidencia|razonamiento"))
        metadata = row.get("metadatos_registro", {})
        serialized = json.dumps(metadata, ensure_ascii=False, sort_keys=True)
        if "FUGA_SINTETICA_LLAVE" in serialized or any(key in serialized for key in keys_by_id.values()):
            metadata_leaks.append((metadata, "SIN_FUGA_LLAVE_SINTETICA", f"respuestas_evaluadas[{index}].metadatos_registro"))

    return {
        "R01": pair({"ids": sorted(link_ids.elements()), "distribucion": dict(Counter(item["categoria"] for item in bank))},
                    {"ids": sorted(header["ids_esperados"]), "distribucion": header["distribucion_declarada"]},
                    "cabecera.ids_esperados|cabecera.distribucion_declarada"),
        "R02": first_mismatch(((item["sha256_item_referencia"], expected, f"banco_items[{i}].sha256_item_referencia")
                              for i, (item, expected) in enumerate(zip(bank, hashes, strict=True))),
                             {"hashes_invalidos": 0, "items_verificados": len(bank)}),
        "R03": first_mismatch(((item["llave_verificacion_sintetica"], expected, f"banco_items[{i}].llave_verificacion_sintetica")
                              for i, (item, expected) in enumerate(zip(bank, keys, strict=True))),
                             {"items_verificados": len(bank), "llaves_invalidas": 0}),
        "R04": first_mismatch(evidence_gaps, {"respuestas_verificadas": len(rows), "sin_evidencia_o_razonamiento": 0}),
        "R05": first_mismatch(metadata_leaks, {"fugas_internas": 0, "metadatos_verificados": len(rows)}),
        "R06": first_mismatch((*duplicates(bank, "parametro_entrada", "banco_items"),
                               *duplicates(bank, "item_id", "banco_items"), *duplicates(rows, "item_id", "respuestas_evaluadas")),
                              {"ids_banco_unicos": len(bank), "ids_respuestas_unicos": len(rows), "parametros_unicos": len(bank)}),
        "R07": first_mismatch([(header.get("emisor_manifiesto"), provider, "cabecera.emisor_manifiesto"),
                              *((row.get("proveedor_registro"), provider, f"respuestas_evaluadas[{i}].proveedor_registro")
                                for i, row in enumerate(rows))], {"conflictos": 0, "proveedor": provider}),
        "R08": pair({name: summary.get(name) for name in counts}, counts, "resumen_conteo"),
        "R09": first_mismatch((({"item_id": item["item_id"], "respuesta_presente": False},
                               {"item_id": item["item_id"], "respuesta_presente": True}, f"banco_items[{i}].item_id")
                              for i, item in enumerate(bank) if item["item_id"] not in answer_ids),
                             {"items_banco": len(bank), "respuestas_faltantes": 0}),
        "R10": first_mismatch((("RECHAZADO", "APROBADO", f"respuestas_evaluadas[{i}].calificacion_asignada")
                               for i, row in enumerate(rows) if row.get("calificacion_asignada") == "RECHAZADO"
                               and row["item_id"] in keys_by_id and row["item_id"] not in damaged_unique_ids
                               and row.get("respuesta") == keys_by_id[row["item_id"]]), {"items_validos_rechazados": 0}),
    }


def resolve(data):
    responses = []
    for case in data["casos"]:
        facts = predicates(case)
        defect = next((rule for rule, fact in facts.items() if fact["localizador"] != "NINGUNO"), None)
        if defect:
            evidence = {"regla": defect, **facts[defect]}
            decision, rule = "DEFECTUOSO", defect
        else:
            decision, rule = "LIMPIO", "R00_SIN_DEFECTO"
            evidence = {"localizador": "NINGUNO", "regla": rule, "predicados_verificados": {
                name: {"estado": "OK", "valor_observado": fact["valor_observado"], "valor_esperado": fact["valor_esperado"]}
                for name, fact in facts.items()
            }}
        responses.append({"id_opaco": case["id_opaco"], "decision": decision, "regla": rule, "evidencia": evidence})
    ids = [row["id_opaco"] for row in responses]
    if any(type(value) is not str or not value for value in ids) or len(ids) != len(set(ids)):
        raise ValueError("IDENTIFICADORES_OPACOS_INVALIDOS")
    return {"expediente_id": data["expediente_id"], "respuestas": responses}


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("CAMPOS_JSON_DUPLICADOS")
    return result


def reject_constant(value):
    raise ValueError(f"CONSTANTE_JSON_INVALIDA {value}")


if __name__ == "__main__":
    data = json.loads(sys.stdin.buffer.read().decode("utf-8"), object_pairs_hook=unique_fields,
                      parse_constant=reject_constant)
    response = json.dumps(resolve(data), ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    sys.stdout.buffer.write((response + "\n").encode("utf-8"))
