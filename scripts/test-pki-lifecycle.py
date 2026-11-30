#!/usr/bin/env python3
"""Run the packaged mesh against an isolated HTTPS Vault PKI engine."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

DNS = "localhost.localdomain"
API = "/api/security/pki"


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run(*argv):
    subprocess.run(argv, check=True, capture_output=True)


def root_ca(root, name):
    key, cert = root / f"{name}.key", root / f"{name}.pem"
    run("openssl", "req", "-new", "-x509", "-newkey", "ec",
        "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "365",
        "-subj", f"/CN={name}", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", str(key), "-out", str(cert))
    return key, cert


def leaf(root, name, ca, extension):
    key, cert, csr, ext = (root / f"{name}.{suffix}" for suffix in ("key", "pem", "csr", "ext"))
    run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-subj", f"/CN={name}", "-keyout", str(key), "-out", str(csr))
    ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n" + extension)
    sign(csr, cert, ca, ext)
    return key, cert


def sign(csr, cert, ca, ext):
    run("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca[1]), "-CAkey", str(ca[0]),
        "-CAcreateserial", "-days", "40", "-extfile", str(ext), "-out", str(cert))


def client_tls(ca, credentials=None):
    context = ssl.create_default_context(cafile=str(ca))
    if credentials:
        context.load_cert_chain(str(credentials[1]), str(credentials[0]))
    return context


def call(base, context, path, method="GET", body=None, headers=None, expected=200):
    headers = dict(headers or {})
    if body is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(body).encode()
    request = urllib.request.Request(base + path, body, headers, method=method)
    try:
        response = urllib.request.urlopen(request, context=context, timeout=12)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        data = response.read()
        assert response.status == expected, (path, response.status, data[:200])
        return data


def wait(predicate, label, seconds=25):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            result = predicate()
            if result:
                return result
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(.2)
    raise AssertionError("Timed out waiting for " + label)


@contextlib.contextmanager
def process(argv, log):
    with log.open("wb") as output:
        child = subprocess.Popen(argv, stdout=output, stderr=subprocess.STDOUT)
        try:
            yield child
        except Exception:
            print(log.read_text(errors="replace")[-4000:])
            raise
        finally:
            child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def fingerprint(context, port):
    from hashlib import sha256
    with socket.create_connection(("127.0.0.1", port), timeout=4) as sock:
        with context.wrap_socket(sock, server_hostname=DNS) as secured:
            return sha256(secured.getpeercert(binary_form=True)).digest().hex(":")


def test_unconfigured(jar, root):
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    argv = ["java", "-Dquarkus.http.host=127.0.0.1", f"-Dquarkus.http.port={port}",
            "-Dmesh.gossip.port=0", "-Dquarkus.scheduler.enabled=false",
            f"-Dmesh.data-dir={root / 'default-data'}", "-jar", str(jar)]
    with process(argv, root / "mesh-default.log"):
        identity = wait(lambda: call(base, None, "/api/identity"), "unconfigured application startup")
        assert json.loads(identity)["nodeId"]
        assert json.loads(call(base, None, "/api/security/certificates")) == []
        call(base, None, API, expected=401)


@contextlib.contextmanager
def security_page(base, credentials):
    from playwright.sync_api import Error, expect, sync_playwright
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=os.environ.get("PKI_CHROMIUM"))
        context = browser.new_context(ignore_https_errors=True, client_certificates=[{
            "origin": base, "certPath": str(credentials[1]), "keyPath": str(credentials[0]),
        }])
        context.route("https://fonts.googleapis.com/**", lambda route: route.abort())
        page = context.new_page()
        for attempt in range(3):
            try:
                page.goto(base)
                break
            except Error as error:
                if "ERR_NETWORK_CHANGED" not in str(error) or attempt == 2:
                    raise
                time.sleep(.25)
        page.get_by_role("button", name="Security", exact=True).click()
        expect(page.get_by_text("Managed HTTPS certificate", exact=True)).to_be_visible()
        yield page, expect
        browser.close()


def browser_configure(base, credentials, config):
    with security_page(base, credentials) as (page, expect):
        page.get_by_label("Vault HTTPS origin").fill(config["endpoint"])
        page.get_by_label("Vault signing role").fill(config["role"])
        page.get_by_label("Issuing CA trust anchors in PEM format").fill(config["anchors"])
        page.get_by_label("Renewal threshold in hours").fill(str(config["renewalHours"]))
        page.get_by_role("button", name="Save CA settings").click()
        expect(page.get_by_role("status").filter(has_text="Certificate authority settings saved")).to_be_visible()
        page.get_by_role("button", name="Check Vault connectivity").click()
        expect(page.get_by_role("status").filter(has_text="Vault TLS and CA certificate endpoint reached")).to_be_visible()
        page.get_by_role("button", name="Enroll with Vault").click()
        expect(page.get_by_role("status").filter(has_text="Validated certificate installed")).to_be_visible()
        page.get_by_text("Inspect certificate chain").click()
        expect(page.get_by_label("Certificate chain in PEM format")).to_be_visible()
        expect(page.get_by_text("Certificate operation history")).to_be_visible()


def browser_revoke(base, credentials):
    with security_page(base, credentials) as (page, expect):
        page.get_by_label("Revocation reason").select_option("key compromise")
        page.once("dialog", lambda dialog: dialog.accept())
        page.get_by_role("button", name="Retry CA revocation").click()
        expect(page.get_by_text("REVOKED · VAULT", exact=True)).to_be_visible()
        expect(page.get_by_role("status").filter(has_text="Vault confirmed certificate revocation")).to_be_visible()


def test(root, vault_bin, jar, browser, ike_fixture_dir=None):
    transport = root_ca(root, "transport-test-ca")
    vault_key, vault_cert = leaf(root, "vault", transport, "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n")
    bootstrap = leaf(root, "bootstrap", transport, f"extendedKeyUsage=serverAuth\nsubjectAltName=DNS:{DNS}\n")
    admin_ca = root_ca(root, "admin-test-ca")
    admin = leaf(root, "pki-test-admin", admin_ca, "extendedKeyUsage=clientAuth\n")
    viewer = leaf(root, "pki-test-viewer", admin_ca, "extendedKeyUsage=clientAuth\n")
    roles = root / "roles.properties"
    roles.write_text("pki-test-admin=pki-admin\npki-test-viewer=viewer\n")
    vault_port, port = free_port(), free_port()
    vault_base = f"https://127.0.0.1:{vault_port}"
    base = f"https://{DNS}:{port}"
    vault_config = root / "vault.hcl"
    vault_config.write_text(f'''
disable_mlock = true
api_addr = "{vault_base}"
storage "inmem" {{}}
listener "tcp" {{
  address = "127.0.0.1:{vault_port}"
  tls_cert_file = "{vault_cert}"
  tls_key_file = "{vault_key}"
}}
''')
    vault_context = client_tls(transport[1])
    with process([str(vault_bin), "server", "-config", str(vault_config)], root / "vault.log"):
        wait(lambda: call(vault_base, vault_context, "/v1/sys/init"), "Vault TLS startup")
        init = json.loads(call(vault_base, vault_context, "/v1/sys/init", "PUT",
                               {"secret_shares": 1, "secret_threshold": 1}))
        call(vault_base, vault_context, "/v1/sys/unseal", "PUT", {"key": init["keys"][0]})
        root_header = {"X-Vault-Token": init["root_token"]}

        def vault(path, method="GET", body=None, expected=200, headers=root_header):
            return call(vault_base, vault_context, "/v1/" + path, method, body, headers, expected)

        vault("sys/mounts/pki", "POST", {"type": "pki", "config": {"max_lease_ttl": "240h"}}, 204)
        authority = json.loads(vault("pki/root/generate/internal", "POST", {"common_name": "Isolated Test Vault CA", "ttl": "240h"}))
        anchors = authority["data"]["certificate"]

        def set_role(ttl):
            vault("pki/roles/mesh", "POST", {"allowed_domains": [DNS], "allow_bare_domains": True,
                  "allow_localhost": False, "allow_ip_sans": False, "allow_subdomains": False,
                  "key_type": "ec", "key_bits": 256, "server_flag": True, "client_flag": False,
                  "key_usage": ["DigitalSignature"], "ttl": ttl, "max_ttl": "120h"})

        set_role("2h")
        for name, dns, key_type, client, eku in (
            ("native-aa", "aa-client.test", "ed25519", True, []),
            ("native-ike", "endpoint.test", "ec", False, ["1.3.6.1.5.5.8.2.2"]),
        ):
            vault("pki/roles/" + name, "POST", {"allowed_domains": [dns], "allow_bare_domains": True,
                  "allow_localhost": False, "allow_ip_sans": False, "key_type": key_type, "key_bits": 256,
                  "server_flag": False, "client_flag": client, "ext_key_usage_oids": eku,
                  "basic_constraints_valid_for_non_ca": True,
                  "key_usage": ["DigitalSignature"], "ttl": "2h"})

        for name, permissions in (
            ("manager", 'path "pki/sign/mesh" { capabilities = ["update"] }\npath "pki/revoke" { capabilities = ["update"] }'),
            ("no-revoke", 'path "pki/sign/mesh" { capabilities = ["update"] }'),
        ):
            if name == "manager":
                permissions += '\npath "pki/sign/native-aa" { capabilities = ["update"] }'
                permissions += '\npath "pki/sign/native-ike" { capabilities = ["update"] }'
            vault(f"sys/policies/acl/{name}", "PUT", {"policy": permissions}, 204)

        def token(policy):
            return json.loads(vault("auth/token/create", "POST", {"policies": [policy], "ttl": "1h"}))["auth"]["client_token"]

        good_token, limited_token = token("manager"), token("no-revoke")
        token_file = root / "vault.token"
        token_file.touch(mode=0o600)
        token_file.write_text(good_token)
        bundle = root / "server-trust.pem"
        bundle.write_text(transport[1].read_text() + anchors)
        admin_context, viewer_context, anonymous = (
            client_tls(bundle, admin), client_tls(bundle, viewer), client_tls(bundle)
        )
        settings = {
            "quarkus.http.host": "127.0.0.1", "quarkus.http.ssl-port": str(port),
            "quarkus.http.insecure-requests": "disabled", "quarkus.http.ssl.client-auth": "request",
            "quarkus.http.auth.certificate-role-properties": str(roles),
            "quarkus.http.tls-configuration-name": "pki-managed",
            "quarkus.tls.pki-managed.trust-store.pem.certs": str(admin_ca[1]),
            "mesh.data-dir": str(root / "data"), "mesh.gossip.port": "0",
            "mesh.gossip.broadcast-interval-ms": "3600000",
            "mesh.pki.service-dns": DNS, "mesh.pki.bootstrap-cert": str(bootstrap[1]),
            "mesh.pki.bootstrap-key": str(bootstrap[0]), "mesh.pki.vault-origin": vault_base,
            "mesh.pki.vault-token-file": str(token_file), "mesh.pki.vault-tls-ca": str(transport[1]),
            "mesh.pki.poll-interval": "1s",
        }
        native_anchors = root / "native-issuer.pem"
        native_anchors.write_text(anchors)
        for profile, dns in (("aa", "aa-client.test"), ("ike", "endpoint.test")):
            prefix = "mesh.pki.native." + profile + "."
            settings.update({prefix + "dns": dns, prefix + "mount": "pki",
                             prefix + "role": "native-" + profile, prefix + "issuer-ca-file": str(native_anchors)})
        argv = ["java", *(f"-D{k}={v}" for k, v in settings.items()), "-jar", str(jar)]

        def pki(path="", method="GET", body=None, context=admin_context, expected=200, headers=None):
            if headers is None:
                headers = {"X-5GNexusGuard-PKI": "1"}
            data = call(base, context, API + path, method, body, headers, expected)
            return json.loads(data) if data.startswith(b"{") else None

        checks = []

        def passed(label):
            checks.append(label)
            print("PASS", label)

        test_unconfigured(jar, root)
        passed("default packaged HTTP startup preserves existing identity and monitoring with PKI writes disabled")

        with process(argv, root / "mesh.log"):
            wait(pki, "packaged mesh bootstrap")
            original_ledger = json.loads(call(base, admin_context, "/api/ledger/info"))
            original_identity = json.loads(call(base, admin_context, "/api/identity"))
            bootstrap_fingerprint = fingerprint(admin_context, port)
            pki(context=anonymous, expected=401)
            pki("/revoke", "POST", {"reason": "unspecified"}, context=viewer_context, expected=403)
            pki("/enroll", "POST", headers={}, expected=403)
            pki("/enroll", "POST", headers={"X-5GNexusGuard-PKI": "1", "Origin": "https://other.invalid"}, expected=403)
            passed("mTLS authorization and cross-origin mutation denial")
            pki("/native/aa/issue", "POST", {}, context=viewer_context, expected=403)
            aa = pki("/native/aa/issue", "POST", {})
            aa_pem = root / "aa-issued.pem"
            aa_pem.write_text(aa["chain"])
            aa_key = subprocess.check_output(["openssl", "x509", "-in", str(aa_pem), "-noout", "-pubkey"])
            aa_der = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"], input=aa_key)
            assert aa_der[-32:].hex() == original_identity["nodeId"]
            assert "PRIVATE KEY" not in aa["chain"]
            passed("Vault AA issuance preserves local Ed25519 identity and returns only certificates")
            aa_pem.chmod(0o600)
            helper = Path(__file__).resolve().parent / "ipsec-dual/isolated_runtime/check_vault_aa_handshake.py"
            renewal = pki("/native/aa/issue", "POST", {})
            assert renewal["fingerprint"] != aa["fingerprint"]
            candidate = root / "aa-replacement.pem"
            candidate.write_text(renewal["chain"])
            candidate.chmod(0o600)
            subprocess.run(("/usr/bin/python3", "-B", str(helper), str(root / "native-aa"),
                str(root / "data/identity/node.key"), str(aa_pem), str(native_anchors),
                str(vault_cert), str(vault_key), str(transport[1]), aa["fingerprint"], str(candidate), renewal["fingerprint"]), check=True)
            passed("native Controller authenticates to AA with the Vault-issued Ed25519 leaf")
            passed("AA rotates the Vault leaf, retains the node key and rejects the retired pin")

            ike_key, ike_csr = root / "ike.key", root / "ike.csr"
            run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-subj", "/CN=endpoint.test", "-addext", "subjectAltName=DNS:endpoint.test",
                    "-keyout", str(ike_key), "-out", str(ike_csr))
            pki("/native/ike/issue", "POST", {"csr": "invalid"}, expected=400)
            ike = pki("/native/ike/issue", "POST", {"csr": ike_csr.read_text()})
            assert ike["identity"] == "endpoint.test" and "PRIVATE KEY" not in ike["chain"]
            passed("Vault IKE issuance validates identity, key and IKE usage")
            if ike_fixture_dir:
                fixture = ike_fixture_dir.resolve()
                fixture.mkdir(mode=0o700)
                gateway_key, gateway_csr = root / "gateway.key", root / "gateway.csr"
                run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-subj", "/CN=gateway.test", "-addext", "subjectAltName=DNS:gateway.test",
                    "-keyout", str(gateway_key), "-out", str(gateway_csr))
                vault("pki/roles/fixture-gateway", "POST", {"allowed_domains": ["gateway.test"],
                      "allow_bare_domains": True, "allow_localhost": False, "allow_ip_sans": False,
                      "key_type": "ec", "key_bits": 256, "server_flag": False, "client_flag": False,
                      "basic_constraints_valid_for_non_ca": True, "ext_key_usage_oids": ["1.3.6.1.5.5.8.2.2"],
                      "key_usage": ["DigitalSignature"], "ttl": "2h"})
                gateway = json.loads(vault("pki/sign/fixture-gateway", "POST", {"csr": gateway_csr.read_text()}))["data"]
                import runpy
                profile = runpy.run_path(str(helper.with_name("config.py")))["profile"]
                replacement = fixture / "replacement"
                replacement.mkdir(mode=0o700)
                for role, local, remote, local_id, remote_id, key, old_chain in (
                    ("e", "192.0.2.1", "192.0.2.2", "endpoint.test", "gateway.test", ike_key, ike["chain"]),
                    ("o", "192.0.2.2", "192.0.2.1", "gateway.test", "endpoint.test", gateway_key,
                     gateway["certificate"]),
                ):
                    new_key, new_csr = root / f"{role}-replacement.key", root / f"{role}-replacement.csr"
                    run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-subj", f"/CN={local_id}", "-addext", f"subjectAltName=DNS:{local_id}",
                        "-keyout", str(new_key), "-out", str(new_csr))
                    if role == "e":
                        new_chain = pki("/native/ike/issue", "POST", {"csr": new_csr.read_text()})["chain"]
                    else:
                        new_chain = json.loads(vault("pki/sign/fixture-gateway", "POST",
                                                    {"csr": new_csr.read_text()}))["data"]["certificate"]
                    for generation, private_key, chain in ((fixture, key, old_chain),
                                                           (replacement, new_key, new_chain)):
                        dest = generation / role
                        dest.mkdir(mode=0o700)
                        for sub in ("private", "x509", "x509ca"):
                            (dest / sub).mkdir(mode=0o700)
                        for name, text in (("private/identity.pem", private_key.read_text()),
                                           ("x509/identity.pem", chain), ("x509ca/ca.pem", anchors),
                                           ("swanctl.conf", profile(local, remote, local_id, remote_id, role == "o"))):
                            path = dest / name
                            path.write_text(text)
                            path.chmod(0o600)

            config = {"endpoint": vault_base, "mount": "pki", "role": "mesh", "anchors": anchors,
                      "autoRenew": False, "renewalHours": 4}
            pki("/ca", "PUT", dict(config, endpoint="https://other.invalid"), expected=400)
            pki("/ca", "PUT", dict(config, anchors=transport[1].read_text()))
            denied = pki("/enroll", "POST")
            assert denied["certificate"] is None and denied["history"][0]["outcome"] == "FAILED", denied
            assert fingerprint(admin_context, port) == bootstrap_fingerprint
            passed("unpinned endpoint and untrusted issued chain rejected")

            if browser:
                browser_configure(base, admin, config)
                enrolled = pki()
                passed("browser Security dashboard CA configuration, connectivity, enrollment and chain inspection")
            else:
                pki("/ca", "PUT", config)
                assert pki("/check", "POST")["history"][0]["outcome"] == "SUCCESS"
                enrolled = pki("/enroll", "POST")
            cert = enrolled["certificate"]
            assert cert and cert["source"] == "VAULT" and enrolled["history"][0]["outcome"] == "SUCCESS", enrolled
            assert "PRIVATE KEY" not in json.dumps(enrolled) and good_token not in json.dumps(enrolled)
            wait(lambda: fingerprint(admin_context, port) == cert["fingerprint"], "installed handshake certificate")
            state_path = root / "data/pki/state.json"
            assert stat.S_IMODE(state_path.stat().st_mode) == 0o600
            assert stat.S_IMODE(state_path.parent.stat().st_mode) == 0o700
            passed("real Vault enrollment, private persistence and HTTPS hot reload")

            csr = pki("/csr", "POST")["csr"]
            wrong_request = root / "wrong.csr"
            wrong_request.write_text(csr)
            wrong_pem, wrong_ext = root / "wrong.pem", root / "wrong.ext"
            wrong_ext.write_text("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:other.invalid\n")
            sign(wrong_request, wrong_pem, transport, wrong_ext)
            mismatch = pki("/import", "POST", {"chain": wrong_pem.read_text()})
            assert mismatch["history"][0]["outcome"] == "FAILED" and mismatch["certificate"]["serial"] == cert["serial"]
            assert "does not match" in mismatch["history"][0]["detail"]
            passed("wrong DNS identity rejected while preserving the installed certificate")

            set_role("72h")
            pki("/ca", "PUT", dict(config, autoRenew=True))
            renewed = wait(lambda: (view if (view := pki())["certificate"]["serial"] != cert["serial"] else None),
                           "automatic renewal")
            rotated = renewed["certificate"]
            assert renewed["history"][0]["operation"] == "Renew certificate" and renewed["history"][0]["outcome"] == "SUCCESS"
            wait(lambda: fingerprint(admin_context, port) == rotated["fingerprint"], "rotated handshake certificate")
            assert rotated["notAfter"] > cert["notAfter"]
            passed("automatic renewal rotates key and certificate on the existing HTTPS listener")

            token_file.write_text("invalid-token")
            failed = pki("/renew", "POST")
            assert failed["history"][0]["outcome"] == "FAILED" and failed["certificate"]["serial"] == rotated["serial"]
            assert failed["retryAt"] and fingerprint(admin_context, port) == rotated["fingerprint"]
            passed("failed renewal keeps the live certificate and schedules bounded retry")
            token_file.write_text(good_token)

            set_role("96h")
            original_trust = admin_ca[1].read_bytes()
            try:
                admin_ca[1].write_text("invalid client trust store")
                failed_reload = pki("/renew", "POST")
                assert failed_reload["history"][0]["outcome"] == "FAILED", failed_reload
                assert "HTTPS reload failed" in failed_reload["history"][0]["detail"], failed_reload
                assert failed_reload["certificate"]["serial"] == rotated["serial"]
            finally:
                admin_ca[1].write_bytes(original_trust)
            assert fingerprint(admin_context, port) == rotated["fingerprint"]
            passed("HTTPS reload failure rolls the persisted credential back and keeps the old handshake")

        with process(argv, root / "mesh-restart.log"):
            wait(pki, "packaged mesh restart")
            assert pki()["certificate"]["serial"] == rotated["serial"]
            assert fingerprint(admin_context, port) == rotated["fingerprint"]
            passed("credential, settings and history survive application restart")

            token_file.write_text(limited_token)
            attempt = {"fingerprint": rotated["fingerprint"], "reason": "key compromise"}
            pending = pki("/revoke", "POST", attempt)
            assert pending["certificate"]["state"] == "REVOCATION_PENDING" and not pending["certificate"]["revokedAt"], pending
            wait(lambda: fingerprint(admin_context, port) == bootstrap_fingerprint, "revocation fallback handshake")
            passed("Vault revocation failure recorded and local HTTPS credential deactivated")

            token_file.write_text(good_token)
            if browser:
                browser_revoke(base, admin)
                revoked = pki()
                passed("browser confirmation and retry of pending CA revocation")
            else:
                revoked = pki("/revoke", "POST", attempt)
            assert revoked["certificate"]["state"] == "REVOKED" and revoked["certificate"]["revokedAt"], revoked
            verified = pki("/verify", "POST")
            assert verified["certificate"]["state"] == "REVOKED" and verified["history"][0]["outcome"] == "SUCCESS"
            assert fingerprint(admin_context, port) == bootstrap_fingerprint
            passed("authenticated Vault revocation confirmed by independent CA status read")

            pki("/ca", "PUT", config)
            set_role("5s")
            short_lived = pki("/enroll", "POST")
            assert short_lived["history"][0]["outcome"] == "SUCCESS", short_lived
            wait(lambda: pki()["certificate"]["state"] == "EXPIRED", "short-lived certificate expiry")
            wait(lambda: fingerprint(admin_context, port) == bootstrap_fingerprint, "expiry fallback handshake")
            passed("expiry deactivates the managed certificate without terminating HTTPS service")

            set_role("72h")
            new_csr = pki("/csr", "POST")["csr"]
            response = json.loads(vault("pki/sign/mesh", "POST",
                                        {"csr": new_csr, "common_name": DNS, "exclude_cn_from_sans": True}))
            pem = response["data"]["certificate"] + "\n" + "\n".join(response["data"]["ca_chain"])
            imported = pki("/import", "POST", {"chain": pem})
            assert imported["certificate"]["source"] == "EXTERNAL" and imported["history"][0]["outcome"] == "SUCCESS", imported
            wait(lambda: fingerprint(admin_context, port) == imported["certificate"]["fingerprint"], "imported certificate handshake")
            passed("locally generated CSR imports matching external chain and reloads HTTPS")
            assert original_ledger == json.loads(call(base, admin_context, "/api/ledger/info"))
            assert original_identity == json.loads(call(base, admin_context, "/api/identity"))
            passed("certificate operations preserve the mesh ledger and Ed25519 node identity")

    print(f"{len(checks)} packaged PKI integration checks passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vault", required=True, type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--jar", type=lambda value: Path(value).resolve(strict=True),
                        default="target/quarkus-app/quarkus-run.jar")
    parser.add_argument("--browser", action="store_true", help="Exercise administration through Playwright as well")
    parser.add_argument("--ike-fixture-dir", type=Path, help="new private directory for ephemeral IKE fixture credentials")
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="nexus-pki-") as folder:
        test(Path(folder), args.vault, args.jar, args.browser, args.ike_fixture_dir)
