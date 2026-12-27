#!/usr/bin/env python3
"""Build the local OIDF RAR, plain OAuth, PKI and production plans from setup-config's fixtures."""

import base64
import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile

SERVER = Path(__file__).resolve().parents[1]
CONFIG = SERVER / "oidf-config"
CA_CERT = "ca.crt"


def read(name):
    return json.loads((CONFIG / name).read_text())


def write(name, data, mode=0o600):
    if (CONFIG / name).is_file() and read(name) == data:
        return
    with tempfile.NamedTemporaryFile(mode="w", dir=CONFIG, delete=False) as output:
        json.dump(data, output, indent=2)
        output.write("\n")
        os.fchmod(output.fileno(), mode)
    os.replace(output.name, CONFIG / name)


def baseline_variants():
    baseline = read("baseline-plan.json")
    baseline = json.loads(json.dumps(baseline).replace("conformance-as-baseline", "conformance-as-client-auth-pki"))
    rar = copy.deepcopy(baseline)
    rar["alias"] = "fapigo-sp-pkjwt-dpop-rar"
    rar["resource"]["richAuthorizationRequest"] = [
        {"type": "transaction_approval", "actions": ["approve"], "amount": "25.00"}
    ]
    write("rar-plan.json", rar)

    oauth = copy.deepcopy(baseline)
    oauth["alias"] = "fapigo-sp-pkjwt-dpop-plain-oauth"
    oauth["resource"]["resourceUrl"] = oauth["resource"]["resourceUrl"].removesuffix("/userinfo") + "/accounts"
    for client in [oauth["client"], oauth["client2"], *[o["client"] for o in oauth["override"].values() if "client" in o]]:
        client["scope"] = "accounts offline_access"
    write("plain-oauth-plan.json", oauth)
    clients = read("baseline.config.json")["clients"]
    for client in clients:
        callbacks = client.get("redirect_uris", [])
        client["redirect_uris"] = [uri.replace("/" + baseline["alias"] + "/", "/" + alias + "/")
                                   for uri in callbacks for alias in (rar["alias"], oauth["alias"])
                                   if "/" + baseline["alias"] + "/" in uri]
    return [client for client in clients if client["redirect_uris"]]


def pki_material():
    """Keep the two client key pairs and public root together across local reruns."""
    material = CONFIG / "oidf-client-pki.json"
    if material.exists():
        return json.loads(material.read_text())

    with tempfile.TemporaryDirectory(dir=CONFIG) as scratch:
        path = Path(scratch)

        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=path, check=True, stdout=subprocess.DEVNULL)

        openssl("req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-sha256", "-days", "365", "-subj", "/CN=FAPIgo conformance client CA",
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
                "-keyout", "ca.key", "-out", CA_CERT)
        (path / "leaf.ext").write_text("basicConstraints=critical,CA:FALSE\n"
                                       "keyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n")
        result = {"root": (path / CA_CERT).read_text(), "clients": []}
        for i in (1, 2):
            cn = f"fapigo-sp-mtls-dpop-pki-{i}"
            openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-subj", f"/CN={cn}", "-keyout", "client.key", "-out", "client.csr")
            openssl("x509", "-req", "-sha256", "-days", "365", "-in", "client.csr", "-CA", CA_CERT,
                    "-CAkey", "ca.key", "-set_serial", str(i), "-extfile", "leaf.ext", "-out", "client.crt")
            result["clients"].append({"cn": cn, "cert": (path / "client.crt").read_text(),
                                      "key": (path / "client.key").read_text()})
        saved = path / "material.json"
        saved.touch(mode=0o600)
        saved.write_text(json.dumps(result))
        try:
            os.link(saved, material)
        except FileExistsError:
            return json.loads(material.read_text())
        return result


def pki_variant(baseline_clients):
    material = pki_material()
    old_host, new_host = "conformance-as-client-auth-mtls", "conformance-as-client-auth-pki"
    def move_host(name):
        return json.loads((CONFIG / name).read_text().replace(old_host, new_host))

    plan = move_host("client-auth-mtls-plan.json")
    server = move_host("client-auth-mtls.config.json")
    original_alias = plan["alias"]
    plan["alias"] = "fapigo-sp-mtls-dpop-pki"
    server["client_ca_pem"] = material["root"]
    clients = {entry["id"]: entry for entry in server["clients"]}
    server["clients"] = []
    for cred, role, mtls in zip(material["clients"], ("client", "client2"), ("mtls", "mtls2"), strict=True):
        entry = clients[plan[role]["client_id"]]
        entry["id"] = plan[role]["client_id"] = cred["cn"]
        entry["client_auth_method"] = "tls_client_auth"
        entry["expected_subject_dn"] = "CN=" + cred["cn"]
        entry["redirect_uris"] = [uri.replace("/" + original_alias + "/", "/" + plan["alias"] + "/")
                                  for uri in entry["redirect_uris"]]
        del entry["expected_certificate_thumbprint"]
        server["clients"].append(entry)
        plan[mtls] = {"cert": cred["cert"], "key": cred["key"]}
    server["clients"].extend(baseline_clients)
    write("client-auth-pki.generated.json", server, mode=0o644)
    write("client-auth-pki-plan.json", plan)


def production_variant():
    """The baseline plan against production-as (../production-as), with the
    settings and the secrets its two instances share."""
    alias = "fapigo-sp-pkjwt-dpop-production"
    plan = read("baseline-plan.json")
    original_alias = plan["alias"]
    plan = json.loads(json.dumps(plan).replace("conformance-as-baseline", "conformance-as-production"))
    plan["alias"] = alias
    write("production-plan.json", plan)

    members = ("id", "redirect_uris", "allowed_scopes", "client_assertion_algorithm", "request_object_algorithm", "jwks")
    clients = []
    for client in read("baseline.config.json")["clients"]:
        if client.get("allows_client_credentials_grant"):
            continue
        entry = {member: client[member] for member in members}
        entry["redirect_uris"] = [uri.replace("/" + original_alias + "/", "/" + alias + "/") for uri in entry["redirect_uris"]]
        clients.append(entry)
    write("production.generated.json", {"issuer": "https://conformance-as-production:8443", "clients": clients}, mode=0o644)

    # Kept across reruns: the records in a database still running are
    # sealed with them. Throwaway keys, readable by the container's own
    # user (see generate-server-cert.sh).
    if not (CONFIG / "production-secrets.json").exists():
        key = subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
                             check=True, capture_output=True, text=True).stdout
        write("production-secrets.json", {
            "signing_key_pem": key,
            "sealing_key": base64.b64encode(os.urandom(32)).decode(),
            "cookie_key": base64.b64encode(os.urandom(32)).decode(),
        }, mode=0o644)


if __name__ == "__main__":
    pki_variant(baseline_variants())
    production_variant()
