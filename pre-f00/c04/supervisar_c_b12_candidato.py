"""Integración candidata del inicio atestado con el proceso C aislado en Linux."""

from pathlib import Path
from tempfile import TemporaryDirectory

from acreditacion_c_b12_candidata import require
from capturar_primera_salida_c_b12 import capture
from cotejar_procedencia_acreditacion_c_b12 import claim_start
from ensamblar_b12_candidato import sha


ISOLATOR = Path(__file__).with_name("aislar_c_b12_candidato.sh")


def capture_once(code, inputs, isolator, private_workspace):
    with TemporaryDirectory(prefix="proceso-c-", dir=private_workspace) as directory:
        root = Path(directory) / "root"
        root.mkdir(mode=0o755)
        root.chmod(0o755)
        (root / "usr").mkdir()
        for name in ("bin", "sbin", "lib", "lib64"):
            (root / name).symlink_to(f"usr/{name}", target_is_directory=True)
        script = root / "candidate.py"
        script.write_bytes(code)
        script.chmod(0o444)
        launcher = Path(directory) / "aislar.sh"
        launcher.write_bytes(isolator)
        command = [
            "/usr/bin/sudo", "-n", "--", "/usr/bin/timeout", "--kill-after=2s", "45s",
            "/usr/bin/unshare", "--mount", "--propagation", "private", "--net", "--pid", "--fork",
            "--kill-child", "/bin/bash", str(launcher), str(root),
        ]
        return capture(command, inputs, cwd=directory, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                       timeout=55)


def run_once(private_workspace, identity, sealed, start, bundles, candidate, salt, *,
             isolator_sha256, inventory, order, inputs, predicates, gold):
    """Exercise the pinned launch path only after consuming the one-time start marker."""
    isolator = ISOLATOR.read_bytes()
    require(sha(isolator) == isolator_sha256, "LANZADOR_AISLADO_DISCORDANTE")
    code, delivery = claim_start(identity, sealed, start, bundles, candidate, salt,
                                 private_workspace / "inicio-c-consumido",
                                 inventory=inventory, order=order, inputs=inputs, predicates=predicates, gold=gold)
    return capture_once(code, delivery, isolator, private_workspace)
