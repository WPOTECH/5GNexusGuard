#!/usr/bin/env python3
"""Packaged application peer-contact and tunnel dashboard smoke test."""
import base64
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import urllib.error
import urllib.request

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
helpers = runpy.run_path(str(ROOT / "scripts/test-pki-lifecycle.py"))
CONTACTS = "/api/security/peer-contacts"
TUNNELS = "/api/security/tunnel-observations"
DNS = helpers["DNS"]


def test(root):
    ca = helpers["root_ca"](root, "isolated-admin-ca")
    _, server_cert = server = helpers["leaf"](
        root, "mesh-listener", ca, f"extendedKeyUsage=serverAuth\nsubjectAltName=DNS:{DNS}\n"
    )
    admin = helpers["leaf"](root, "mesh-tester", ca, "extendedKeyUsage=clientAuth\n")
    viewer = helpers["leaf"](root, "pki-only", ca, "extendedKeyUsage=clientAuth\n")
    roles = root / "roles.properties"
    roles.write_text("mesh-tester=mesh-admin\npki-only=pki-admin\n")
    port = helpers["free_port"]()
    base = f"https://{DNS}:{port}"
    admin_context = helpers["client_tls"](ca[1], admin)
    viewer_context = helpers["client_tls"](ca[1], viewer)
    anonymous = helpers["client_tls"](ca[1])
    config = {
        "quarkus.http.host": "127.0.0.1", "quarkus.http.ssl-port": str(port),
        "quarkus.http.ssl.client-auth": "request",
        "quarkus.http.insecure-requests": "disabled",
        "quarkus.http.auth.certificate-role-properties": str(roles),
        "quarkus.http.tls-configuration-name": "pki-managed",
        "quarkus.tls.pki-managed.trust-store.pem.certs": str(ca[1]),
        "mesh.pki.bootstrap-cert": str(server_cert), "mesh.pki.bootstrap-key": str(server[0]),
        "mesh.data-dir": str(root / "data"), "mesh.gossip.port": "0",
        "quarkus.scheduler.enabled": "false",
    }
    java = ["java", *(f"-D{k}={v}" for k, v in config.items()), "-jar", str(ROOT / "target/quarkus-app/quarkus-run.jar")]

    secret = subprocess.check_output(["openssl", "genpkey", "-algorithm", "ED25519"])
    public = subprocess.check_output(["openssl", "pkey", "-pubout", "-outform", "DER"], input=secret)
    assert len(public) == 44
    raw = public[-32:]
    contact = {"nodeId": raw.hex(), "publicKey": base64.b64encode(raw).decode(), "label": "Field router"}
    mutation = {"X-5GNexusGuard-Mesh": "1"}

    def call(path, method="GET", data=None, expected=200, context=admin_context, headers=None):
        return helpers["call"](base, context, path, method, data, headers, expected)

    def denied_without_certificate(path):
        try:
            with urllib.request.urlopen(base + path, context=anonymous, timeout=5):
                raise AssertionError("Anonymous request was accepted")
        except urllib.error.HTTPError as refused:
            assert refused.code in (401, 403), refused.code

    with helpers["process"](java, root / "mesh.log"):
        original = json.loads(helpers["wait"](lambda: call("/api/ledger/info"), "management HTTPS"))
        denied_without_certificate(CONTACTS)
        call(CONTACTS, "POST", contact, 403, viewer_context, mutation)
        call(CONTACTS, "POST", contact, 403)
        call(CONTACTS, "POST", contact, 403, headers=dict(mutation, Origin="https://unrelated.invalid"))
        call(CONTACTS, "POST", dict(contact, nodeId="0" * 64), 400, headers=mutation)
        denied_without_certificate(TUNNELS)
        denied_without_certificate(TUNNELS + "/native-runtime")
        call(TUNNELS + "/native-runtime", expected=403, context=viewer_context)
        assert json.loads(call(TUNNELS + "/native-runtime"))["supervisor"] == "DISABLED"
        denied_without_certificate(TUNNELS + "/native-exporter")
        call(TUNNELS + "/native-exporter", expected=403, context=viewer_context)
        assert json.loads(call(TUNNELS + "/native-exporter"))["state"] == "DISABLED"
        call(TUNNELS + "/disconnect", "POST", {"id": "conn:not-a-tunnel"}, 403, viewer_context, mutation)
        call(TUNNELS + "/disconnect", "POST", {"id": "conn:not-a-tunnel"}, 404, headers=mutation)
        assert json.loads(call(TUNNELS)) == []
        print("PASS mTLS role, mutation origin, invalid identity and unknown tunnel denials")

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=os.environ.get("PKI_CHROMIUM"))
            context = browser.new_context(ignore_https_errors=True, client_certificates=[{
                "origin": base, "certPath": str(admin[1]), "keyPath": str(admin[0]),
            }])
            context.route("https://fonts.googleapis.com/**", lambda route: route.abort())
            page = context.new_page()
            browser_errors = []
            page.on("pageerror", lambda error: browser_errors.append(str(error)))
            assert page.goto(base).ok
            try:
                page.get_by_role("button", name="Peers", exact=True).click(timeout=5_000)
            except Exception as failed:
                raise AssertionError((page.url, page.locator("body").inner_text()[:400], browser_errors)) from failed
            page.get_by_label("Peer node ID").fill(contact["nodeId"])
            page.get_by_label("Peer Ed25519 public key").fill(contact["publicKey"])
            page.get_by_label("Contact label").fill(contact["label"])
            page.get_by_role("button", name="Save peer identity").click()
            expect(page.get_by_role("heading", name=contact["label"])).to_be_visible()
            expect(page.get_by_text("No registration observed")).to_be_visible()
            page.get_by_label("Filter by name or node ID").fill("nonexistent")
            expect(page.get_by_role("heading", name=contact["label"])).to_have_count(0)
            page.get_by_role("button", name="Tunnels", exact=True).click()
            expect(page.get_by_text("No STANDARD tunnels are tracked", exact=False)).to_be_visible()
            page.get_by_label("Connection mode").select_option("DUAL_TUNNEL")
            expect(page.get_by_role("heading", name="DUAL_TUNNEL runtime")).to_be_visible()
            expect(page.get_by_role("status").filter(has_text="Native supervisor · Disabled")).to_be_visible()
            expect(page.get_by_role("status").filter(has_text="Native authorization exporter · Disabled")).to_be_visible()
            page.get_by_role("button", name="Services", exact=True).click()
            page.get_by_role("button", name="+ Expose Service", exact=True).click()
            expect(page.get_by_text("Authorize a TCP service", exact=False)).to_be_visible()
            expect(page.get_by_label("Lease duration in minutes")).to_have_value("60")
            expect(page.get_by_label("Service connection mode")).to_have_value("STANDARD")
            page.get_by_label("Service connection mode").select_option("DUAL_TUNNEL")
            expect(page.get_by_placeholder("127.0.0.1:5432")).to_have_value("10.80.0.2:8080")
            assert page.get_by_placeholder("127.0.0.1:5432").get_attribute("readonly") is not None
            expect(page.get_by_role("button", name="◆ Expose Service", exact=True)).to_be_disabled()
            browser.close()
        print("PASS Chromium contact import, filtering, tunnel mode visibility and bounded STANDARD lease form")
        call(CONTACTS, "POST", contact, 409, headers=mutation)
        assert json.loads(call("/api/ledger/info")) == original
        print("PASS duplicate contacts do not change the local mesh ledger")

    with helpers["process"](java, root / "mesh-restart.log"):
        saved = helpers["wait"](lambda: call(CONTACTS), "restarted management HTTPS")
        assert json.loads(saved)[0]["nodeId"] == contact["nodeId"]
        call(CONTACTS + "/" + contact["nodeId"], "DELETE", headers=mutation)
        assert json.loads(call(CONTACTS)) == []
        assert json.loads(call("/api/ledger/info")) == original
        print("PASS contacts persist across restart and local removal leaves the signed ledger unchanged")


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="nexus-peer-admin-") as folder:
        test(Path(folder))
