"""Primitiva candidata de captura privada, para integrar tras revisión."""

from concurrent.futures import Future
import os
import subprocess
from threading import Thread

from acreditacion_c_b12_candidata import require


MAX_OUTPUT = 512 * 1024


def read_stream(stream, limit, result):
    with stream:
        try:
            retained = bytearray()
            for chunk in iter(lambda: stream.read(64 * 1024), b""):
                # Retain one byte beyond the limit as a rejection signal.
                remaining = limit + 1 - len(retained)
                retained.extend(chunk[:remaining])
        except OSError as error:
            result.set_exception(error)
        else:
            result.set_result(bytes(retained))


def start_reader(limit):
    read_fd, write_fd = os.pipe()
    read_end = os.fdopen(read_fd, "rb")
    write_end = os.fdopen(write_fd, "wb")
    result = Future()
    Thread(target=read_stream, args=(read_end, limit, result), daemon=True).start()
    return write_end, result


def capture(command, inputs, *, cwd, env, timeout):
    """Return only a complete, nonempty stdout from a single successful process."""
    stdout, result = start_reader(MAX_OUTPUT)
    with stdout:
        stderr, errors = start_reader(0)
        with stderr:
            completed = subprocess.run(command, input=inputs, stdout=stdout, stderr=stderr,
                                       cwd=cwd, env=env, timeout=timeout, close_fds=True, check=False)

    # A gap in EOF or a failed read invalidates the capture.
    output, error = result.result(timeout=2), errors.result(timeout=2)
    require(completed.returncode == 0 and not error, "CAPTURA_NO_CONFORME")
    require(0 < len(output) <= MAX_OUTPUT, "PRIMERA_SALIDA_FUERA_DE_LIMITE")
    return output
