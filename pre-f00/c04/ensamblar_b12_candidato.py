"""Partición y ensamblado candidatos. Solo operan en memoria sobre bytes suministrados."""

from collections.abc import Sequence
import hashlib
import json


DELIVERY_FIELDS = {"esquema_version", "expediente_id", "reglas_objetivas", "instrucciones_formato_C", "casos"}
RESPONSE_FIELDS = {"id_opaco", "decision", "regla", "evidencia"}


def canonical(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                       separators=(",", ": "), allow_nan=False) + "\n").encode("utf-8")


def strict(data):
    def unique(pairs):
        item = dict(pairs)
        if len(item) != len(pairs):
            raise ValueError("CLAVES_DUPLICADAS")
        return item

    return json.loads(data.decode("utf-8"), object_pairs_hook=unique)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def partition(delivery, delivery_sha256):
    if sha(delivery) != delivery_sha256:
        raise ValueError("HUELLA_DE_ENTREGA_DISCORDANTE")
    original = strict(delivery)
    if not isinstance(original, dict) or original.keys() != DELIVERY_FIELDS or canonical(original) != delivery:
        raise ValueError("ENTREGA_DISCORDANTE")
    cases = original["casos"]
    if not isinstance(cases, list) or len(cases) != 12:
        raise ValueError("NUMERO_DE_CASOS_DISCORDANTE")
    ids = [case["id_opaco"] for case in cases]
    if any(not isinstance(ident, str) or not ident.strip() for ident in ids) or len(set(ids)) != len(ids):
        raise ValueError("IDENTIFICADORES_DISCORDANTES")
    return tuple(canonical(original | {"casos": [case]}) for case in cases)


def assemble(delivery, delivery_sha256, exchanges: Sequence):
    """Vincula doce primeras salidas y devuelve respuesta y transcripción canónicas."""
    expected = partition(delivery, delivery_sha256)
    if len(exchanges) != len(expected):
        raise ValueError("NUMERO_DE_INTERCAMBIOS_DISCORDANTE")
    original = strict(delivery)
    rows = []
    transcript = []
    for index, ((submitted, first), prepared) in enumerate(zip(exchanges, expected, strict=True)):
        if submitted != prepared:
            raise ValueError("SEGMENTO_DISCORDANTE")
        response = strict(first)
        if (not isinstance(response, dict) or response.keys() != {"expediente_id", "respuestas"}
                or response["expediente_id"] != original["expediente_id"]
                or not isinstance(response["respuestas"], list) or len(response["respuestas"]) != 1):
            raise ValueError("RESPUESTA_DE_SEGMENTO_DISCORDANTE")
        item = response["respuestas"][0]
        ident = original["casos"][index]["id_opaco"]
        if (not isinstance(item, dict) or item.keys() != RESPONSE_FIELDS or item["id_opaco"] != ident
                or item["decision"] not in ("DEFECTUOSO", "LIMPIO")
                or not isinstance(item["regla"], str) or not isinstance(item["evidencia"], dict)):
            raise ValueError("FILA_DE_SEGMENTO_DISCORDANTE")
        rows.append(item)
        transcript.append({"orden": index + 1, "id_opaco": ident,
                           "segmento_sha256": sha(submitted), "salida_sha256": sha(first)})
    answer = canonical({"expediente_id": original["expediente_id"], "respuestas": rows})
    record = canonical({"entrega_sha256": delivery_sha256, "respuesta_sha256": sha(answer),
                        "intercambios": transcript})
    return answer, record
