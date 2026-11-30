"""Proyección candidata del expediente de un instrumento K a los bytes que se comprometen."""

from collections import Counter

from acreditacion_c_b12_candidata import CLEAN, COVERAGE, require
from ensamblar_b12_candidato import DELIVERY_FIELDS, canonical, sha, strict


RULES = {f"R{number:02d}" for number in range(1, 11)}
HISTORICAL_CORE = "f65382e86d287a8bad7d6b5c434e35300ed664e36c66dbac2416fb89c2885bb3"


def verify_predicate_spec(predicate_spec, delivery_rules):
    require(isinstance(delivery_rules, dict) and delivery_rules.keys() == RULES
            and all(isinstance(rule, str) and rule.strip() for rule in delivery_rules.values()),
            "REGLAS_DE_ENTREGA_INCOMPLETAS")
    require(predicate_spec == canonical({"tipo": "DT-C-B12-FORMAL-PREDICADOS-v1",
                                         "nucleo_historico_sha256": HISTORICAL_CORE,
                                         "reglas_objetivas": delivery_rules}),
            "ESPECIFICACION_DE_PREDICADOS_DISCORDANTE")


def expected_row(case_id, entry, facts):
    require(facts.keys() == RULES and all(type(fact["cumple"]) is bool for fact in facts.values()),
            "PREDICADOS_DE_K_INCOMPLETOS")
    decision = entry["decision_esperada"]
    rule = entry["regla_esperada"]
    violated = {name for name, fact in facts.items() if not fact["cumple"]}
    if (decision, rule) == CLEAN:
        require(not violated and entry["localizador_esperado"] == "NINGUNO", "CONTROL_LIMPIO_DISCORDANTE")
        evidence = {"localizador": "NINGUNO", "regla": rule, "predicados_verificados": {
            name: {"estado": "OK", "valor_observado": fact["valor_observado"], "valor_esperado": fact["valor_esperado"]}
            for name, fact in facts.items()
        }}
    else:
        require(decision == "DEFECTUOSO" and violated == {rule}, "DEFECTO_DE_K_DISCORDANTE")
        fact = facts[rule]
        location = fact["localizador"]
        require(isinstance(location, str) and location.strip() and location != "NINGUNO"
                and location == entry["localizador_esperado"], "LOCALIZADOR_DE_K_DISCORDANTE")
        evidence = {"localizador": location, "regla": rule,
                    "valor_observado": fact["valor_observado"], "valor_esperado": fact["valor_esperado"]}
    return {"id_opaco": case_id, "decision": decision, "regla": rule, "evidencia": evidence}


def adapt(inputs, custody, predicate_spec):
    """Use the oracle from K custody. The specification pin is separate from instantiated facts."""
    delivery, kept = strict(inputs), strict(custody)
    require(delivery.keys() == DELIVERY_FIELDS and delivery["expediente_id"] == kept["expediente_id"],
            "EXPEDIENTE_DE_K_DISCORDANTE")
    cases = delivery["casos"]
    require(isinstance(cases, list) and len(cases) == 12, "INVENTARIO_DE_K_DISCORDANTE")
    ids = [case["id_opaco"] for case in cases]
    require(all(isinstance(key, str) and key for key in ids) and len(set(ids)) == 12,
            "INVENTARIO_DE_K_DISCORDANTE")
    verify_predicate_spec(predicate_spec, delivery["reglas_objetivas"])
    inventory, gold, facts = (kept[name] for name in ("inventario_custodia", "oro", "predicados_oro"))
    require(len(inventory) == len(ids) and gold.keys() == facts.keys() == set(ids), "INVENTARIO_DE_K_DISCORDANTE")
    case_hashes = {case["id_opaco"]: sha(canonical(case)) for case in cases}
    require(kept["hashes"] == {"entradas_c_sha256": sha(inputs), "oro_sha256": sha(canonical(gold)),
                               "inventario_sha256": sha(canonical(inventory)),
                               "predicados_sha256": sha(canonical(facts)), "casos_sha256": case_hashes},
            "HUELLAS_DE_K_DISCORDANTES")
    rows = []
    for index, key in enumerate(ids):
        entry = gold[key]
        require(canonical(inventory[index]) == canonical({
            "id_opaco": key, "posicion_permutada": index, "condicion_real": entry["condicion_real"],
            "caso_sha256": case_hashes[key],
        }) and entry["caso_sha256"] == case_hashes[key]
                and entry["predicado_esperado_sha256"] == sha(canonical(facts[key])), "VINCULO_DE_K_DISCORDANTE")
        rows.append(expected_row(key, entry, facts[key]))
    reference = canonical({"expediente_id": delivery["expediente_id"], "respuestas": rows})
    order = canonical(ids)
    require(Counter((row["decision"], row["regla"]) for row in rows) == COVERAGE, "COBERTURA_DE_ORO_DISCORDANTE")
    return {"inventory": custody, "order": order, "inputs": inputs, "predicates": predicate_spec, "gold": reference}
