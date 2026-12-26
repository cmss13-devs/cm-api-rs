"""Run the compiled release with a disposable MariaDB and local OIDC discovery fixture."""

import base64
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]


class Discovery(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        issuer = f"http://127.0.0.1:{self.server.server_port}"
        if self.path == "/.well-known/openid-configuration":
            body = {
                "issuer": issuer,
                "authorization_endpoint": issuer + "/authorize",
                "token_endpoint": issuer + "/token",
                "jwks_uri": issuer + "/keys",
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"],
            }
        elif self.path == "/keys":
            body = {"keys": []}
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())


def run(folder, issuer, db, trusted):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    Path(folder, "Rocket.toml").write_text(f"""
[default]
address="127.0.0.1"
port={port}
secret_key="{base64.b64encode(os.urandom(32)).decode()}"
[default.databases.cmdb]
url={json.dumps(db)}
[default.databases.cmapi]
url={json.dumps(db)}
""")
    Path(folder, "Api.toml").write_text(f"""
[cors]
allowed_origin="https://portal.example.org"
[oidc]
issuer_url="{issuer}"
client_id="test"
client_secret="fixture-only"
redirect_uri="https://portal.example.org/api/auth/callback"
staff_groups=[]
management_groups=[]
session_secret="{os.urandom(32).hex()}"
[authentik]
base_url="https://authentik.example.org"
token="fixture-only"
[ss14auth]
allowed_server_ips=["192.0.2.11"]
trusted_proxy_ips={json.dumps(["127.0.0.1"] if trusted else [])}
""")
    binary = ROOT / "target" / "release" / ("cm-api-rs.exe" if os.name == "nt" else "cm-api-rs")
    base = f"http://127.0.0.1:{port}/api/ss14auth/"
    with open(Path(folder, "server.log"), "w") as logfile:
        server = subprocess.Popen([binary], cwd=folder, stdout=logfile, stderr=logfile)
        try:
            for _ in range(80):
                if server.poll() is not None:
                    raise RuntimeError("Release did not start")
                try:
                    with urlopen(base + "ready", timeout=3) as response:
                        if json.load(response).get("ready") is True:
                            break
                except OSError:
                    time.sleep(0.15)
            else:
                raise RuntimeError("Release did not become ready")
            subprocess.run(
                [sys.executable, str(ROOT.parent / "deploy/check_broker.py"), base], check=True
            )
            request = Request(
                base
                + "api/session/hasJoined?hash=test&userId=00000000-0000-0000-0000-000000000000",
                headers={"X-Real-IP": "192.0.2.11"},
            )
            try:
                response = urlopen(request, timeout=5)
            except HTTPError as err:
                response = err
            with response:
                if response.status != (200 if trusted else 403):
                    raise RuntimeError("Unexpected caller permission")
                if trusted and json.load(response).get("isValid") is not False:
                    raise RuntimeError("Unknown session accepted")
        finally:
            server.terminate()
            server.wait()


if __name__ == "__main__":
    db = os.environ["CM14_TEST_DB"]
    parts = urlsplit(db)
    if parts.scheme != "mysql" or parts.hostname != "127.0.0.1" or not parts.path.endswith("_test"):
        raise ValueError("Use a disposable local MariaDB ending in _test")
    with (
        tempfile.TemporaryDirectory() as tmp,
        ThreadingHTTPServer(("127.0.0.1", 0), Discovery) as provider,
    ):
        threading.Thread(target=provider.serve_forever, daemon=True).start()
        try:
            for trust in [False, True]:
                run(tmp, f"http://127.0.0.1:{provider.server_port}", db, trust)
        finally:
            provider.shutdown()
    print("Passed release startup, anonymous access, direct and trusted ingress checks")
