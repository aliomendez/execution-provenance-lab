"""Send the sealed formal closure to its reviewed private HTTPS endpoint."""

import argparse
from http.client import HTTPSConnection, HTTPException
from io import BytesIO
import os
from pathlib import Path
import re
import ssl
from time import monotonic, sleep
from urllib.parse import parse_qsl, urlencode, urlsplit
from zipfile import ZipFile, ZipInfo

from acreditacion_c_b12_candidata import MAX_DELIVERY_BYTES, require
from cotejar_procedencia_acreditacion_c_b12 import (
    CONTABO_HOST, PREFLIGHT_AUDIENCE, PREFLIGHT_SHA256, PREFLIGHT_WORKFLOW, check_runner,
)
from ensamblar_b12_candidato import canonical, sha, strict


MAX_ZIP = MAX_DELIVERY_BYTES + 64 * 1024
MAX_RESPONSE = 32 * 1024
UPLOAD_PATH = "/c-b12/entrega"
RECEIVER_WAIT_SECONDS = 60
MAX_CERTIFICATE_BYTES = 16 * 1024


def https_url(url):
    require(isinstance(url, str) and url.isascii() and not any(char.isspace() for char in url),
            "URL_DE_ENTREGA_DISCORDANTE")
    parts = urlsplit(url)
    require(parts.scheme == "https" and parts.hostname and parts.username is None
            and parts.password is None and not parts.fragment, "URL_DE_ENTREGA_DISCORDANTE")
    return parts


def receiver_context(path, certificate_sha256):
    """Trust the reviewed certificate for this delivery only, with hostname verification."""
    with path.open("rb") as source:
        raw = source.read(MAX_CERTIFICATE_BYTES + 1)
    require(0 < len(raw) <= MAX_CERTIFICATE_BYTES, "CERTIFICADO_TLS_DISCORDANTE")
    pem = raw.decode("ascii").strip()
    require(sha(ssl.PEM_cert_to_DER_cert(pem)) == certificate_sha256, "CERTIFICADO_TLS_DISCORDANTE")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cadata=pem)
    return context


def exchange(parts, method, *, headers, status, payload=None, context=None, certificate_sha256=None,
             wait_for_receiver=0):
    """No redirects or proxies. Credentials go only to the validated TLS peer."""
    connection = HTTPSConnection(parts.hostname, parts.port, context=context or ssl.create_default_context(), timeout=12)
    target = parts.path + ("?" + parts.query if parts.query else "")
    try:
        if certificate_sha256 is not None:
            deadline = monotonic() + wait_for_receiver
            while True:
                if wait_for_receiver:
                    remaining = deadline - monotonic()
                    require(remaining > 0, "RECEPTOR_TLS_NO_DISPONIBLE")
                    connection.timeout = min(12, remaining)
                try:
                    connection.connect()
                    break
                except (ConnectionRefusedError, ConnectionResetError, TimeoutError):
                    connection.close()
                    remaining = deadline - monotonic()
                    if remaining <= 0:
                        raise
                    sleep(min(1, remaining))
            cert = connection.sock.getpeercert(binary_form=True)
            require(cert and sha(cert) == certificate_sha256, "CERTIFICADO_TLS_DISCORDANTE")
            connection.sock.settimeout(12)
        connection.request(method, target, body=payload, headers=headers)
        response = connection.getresponse()
        require(response.status == status, "ESTADO_HTTP_DE_ENTREGA_DISCORDANTE")
        raw = response.read(MAX_RESPONSE + 1)
        require(0 < len(raw) <= MAX_RESPONSE, "RESPUESTA_DE_ENTREGA_DISCORDANTE")
        return strict(raw)
    finally:
        connection.close()


def oidc_token(environment, audience, *, request=exchange):
    parts = https_url(environment.get("ACTIONS_ID_TOKEN_REQUEST_URL"))
    require(parts.hostname.endswith(".actions.githubusercontent.com") and parts.port in (None, 443)
            and parts.path.startswith("/") and not parts.path.startswith("//"), "ORIGEN_OIDC_DISCORDANTE")
    require(re.fullmatch(r"[A-Za-z0-9:._/-]{1,256}", audience), "AUDIENCIA_OIDC_DISCORDANTE")
    existing = parse_qsl(parts.query, keep_blank_values=True)
    require(not any(key.casefold() == "audience" for key, _ in existing), "AUDIENCIA_OIDC_DUPLICADA")
    authorization = environment.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
    require(re.fullmatch(r"[!-~]{1,16384}", authorization), "CREDENCIAL_OIDC_AUSENTE")
    audience_query = urlencode({"audience": audience})
    query = parts.query + "&" + audience_query if parts.query else audience_query
    reply = request(parts._replace(query=query), "GET", headers={"Authorization": f"Bearer {authorization}"}, status=200)
    token = reply.get("value") if isinstance(reply, dict) else None
    require(isinstance(token, str) and 0 < len(token) <= 16384
            and re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", token, re.ASCII), "RESPUESTA_OIDC_DISCORDANTE")
    return token


def send(endpoint, archive, token, run_id, *, context=None, certificate_sha256=None, wait_for_receiver=0):
    parts = https_url(endpoint)
    require(parts.path == UPLOAD_PATH and not parts.query, "RUTA_DE_ENTREGA_DISCORDANTE")
    require(type(archive) is bytes and 0 < len(archive) <= MAX_ZIP, "TAMANO_DE_ENTREGA_DISCORDANTE")
    response = exchange(parts, "POST", headers={"Authorization": f"Bearer {token}", "Content-Type": "application/zip"},
                        status=201, payload=archive, context=context, certificate_sha256=certificate_sha256,
                        wait_for_receiver=wait_for_receiver)
    receipt = {"estado": "ENTREGA_PRIVADA_RECIBIDA", "entrega_sha256": sha(archive), "run_id": run_id,
               "autoriza_campana": False, "acredita_c": False}
    require(canonical(response) == canonical(receipt), "ACUSE_DE_ENTREGA_DISCORDANTE")
    return receipt


def public_transport_fixture():
    stream = BytesIO()
    entry = ZipInfo("C-B12-transporte-ficticio.txt")
    entry.create_system = 0  # Preserve the already pinned ZIP bytes on Windows and Linux.
    with ZipFile(stream, "w") as archive:
        archive.writestr(entry, b"C-B12 public HTTPS-OIDC smoke test. No bank, no formal accreditation.\n")
    payload = stream.getvalue()
    require(sha(payload) == PREFLIGHT_SHA256, "MUESTRA_PUBLICA_DISCORDANTE")
    return payload


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("endpoint")
    parser.add_argument("audience")
    parser.add_argument("certificate_sha256")
    parser.add_argument("--certificado-receptor", type=Path)
    parser.add_argument("--ensayo-transporte-publico", action="store_true")
    args = parser.parse_args(argv)
    stage = "CONFIGURACION"
    try:
        environment = os.environ
        identity = {"commit": environment.get("GITHUB_SHA", ""), "run_id": environment.get("GITHUB_RUN_ID", "")}
        require(re.fullmatch(r"[0-9a-f]{40}", identity["commit"])
                and re.fullmatch(r"[1-9][0-9]*", identity["run_id"]), "CONTEXTO_DEL_RUNNER_DISCORDANTE")
        require(re.fullmatch(r"[0-9a-f]{64}", args.certificate_sha256), "PIN_TLS_DISCORDANTE")
        context = (receiver_context(args.certificado_receptor, args.certificate_sha256)
                   if args.certificado_receptor else None)
        parts = https_url(args.endpoint)
        require(parts.path == UPLOAD_PATH and not parts.query, "RUTA_DE_ENTREGA_DISCORDANTE")
        if args.ensayo_transporte_publico:
            check_runner(environment, identity, workflow=PREFLIGHT_WORKFLOW)
            require(parts.hostname == CONTABO_HOST and args.certificado_receptor is not None
                    and args.audience == PREFLIGHT_AUDIENCE + identity["run_id"], "PINES_DE_ENTREGA_DISCORDANTES")
            archive = public_transport_fixture()
        else:
            from preparar_cierre_runner_c_b12 import DELIVERY

            check_runner(environment, identity)
            path = Path(environment["RUNNER_TEMP"]) / "c-b12-formal-private" / DELIVERY
            require(path.is_file() and not path.is_symlink(), "ENTREGA_PRIVADA_AUSENTE")
            with path.open("rb") as source:
                archive = source.read(MAX_ZIP + 1)
        require(0 < len(archive) <= MAX_ZIP, "TAMANO_DE_ENTREGA_DISCORDANTE")
        stage = "OIDC"
        token = oidc_token(environment, args.audience)
        stage = "HTTPS_O_ACUSE"
        report = send(args.endpoint, archive, token, identity["run_id"],
                      context=context, certificate_sha256=args.certificate_sha256,
                      wait_for_receiver=RECEIVER_WAIT_SECONDS)
    except (OSError, ValueError, KeyError, HTTPException, KeyboardInterrupt):
        detail = f" ETAPA={stage}" if args.ensayo_transporte_publico else ""
        parser.exit(1, f"ENTREGA_PRIVADA_DETENIDA{detail}\n")
    print(canonical(report).decode("ascii"), end="")


if __name__ == "__main__":
    main()
