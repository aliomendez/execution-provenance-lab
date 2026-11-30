"""Preparación y cotejo sin red del artefacto cifrado de C-B12."""

from io import BytesIO
from stat import S_IFMT, S_IFREG
from zipfile import ZipFile, ZipInfo

from acreditacion_c_b12_candidata import require
from cotejar_procedencia_acreditacion_c_b12 import FORMAL_SUBJECTS, verify_formal
from cotejar_vinculo_job_formal_c_b12 import SUBJECT as JOB_SUBJECT, verify_job
from recibir_acreditacion_c_b12_candidata import dispatch_identity


BUNDLES = tuple(subject.removesuffix(".json") + ".bundle.json" for subject in FORMAL_SUBJECTS)
ENVELOPE = "C-B12-formal-sobre.hpke"
JOB_BUNDLE = JOB_SUBJECT.removesuffix(".json") + ".bundle.json"
FILES = (*FORMAL_SUBJECTS, *BUNDLES, JOB_SUBJECT, JOB_BUNDLE, ENVELOPE)


def _verify_parts(identity, parts, expected_job_id):
    sealed, start, receipt = (parts[name] for name in FORMAL_SUBJECTS)
    bundles = tuple(parts[name] for name in BUNDLES)
    report = verify_formal(identity, sealed, start, receipt, parts[ENVELOPE], bundles)
    job = verify_job(identity, expected_job_id, receipt, bundles[-1], parts[JOB_SUBJECT], parts[JOB_BUNDLE])
    return report | {"vinculo_job": job}


def build_artifact(identity, parts, *, expected_job_id, max_unpacked_bytes):
    """Package only the signed closure and encrypted envelope from the validated job."""
    pieces = dict(parts)
    require(pieces.keys() == set(FILES), "INVENTARIO_DE_EXPORTACION_DISCORDANTE")
    require(all(type(raw) is bytes and raw for raw in pieces.values())
            and sum(map(len, pieces.values())) <= max_unpacked_bytes,
            "TAMANO_O_TIPO_DE_EXPORTACION_DISCORDANTE")
    _verify_parts(identity, pieces, expected_job_id)
    stream = BytesIO()
    with ZipFile(stream, "w") as artifact:
        for name in FILES:
            artifact.writestr(ZipInfo(name), pieces[name])
    return stream.getvalue()


def check_artifact(source, dispatch_record, expected_dispatch_sha256, *, expected_job_id, max_unpacked_bytes):
    """Validate the encrypted export against independently pinned dispatch and job evidence."""
    identity = dispatch_identity(dispatch_record, expected_dispatch_sha256)
    with ZipFile(source) as artifact:
        members = artifact.infolist()
        require(len(members) == len(FILES) and {entry.filename for entry in members} == set(FILES),
                "INVENTARIO_DE_EXPORTACION_DISCORDANTE")
        require(all((entry.flag_bits & 1) == 0 and S_IFMT(entry.external_attr >> 16) in (0, S_IFREG)
                    and entry.file_size > 0 for entry in members)
                and sum(entry.file_size for entry in members) <= max_unpacked_bytes,
                "TAMANO_O_TIPO_DE_EXPORTACION_DISCORDANTE")
        parts = {name: artifact.read(name) for name in FILES}
    return parts, _verify_parts(identity, parts, expected_job_id)
