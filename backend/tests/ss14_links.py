"""Exercise the debug broker with simulated providers and a disposable local MariaDB."""

import base64
import json
import os
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, unquote, urlparse
from urllib.request import Request, urlopen

import pymysql

if __name__ != "__main__":
    raise RuntimeError("Run this test as a standalone script")
if not __debug__:
    raise RuntimeError("Run with Python assertions enabled")
binary = (
    Path(__file__).resolve().parents[1]
    / "target"
    / "debug"
    / ("cm-api-rs.exe" if os.name == "nt" else "cm-api-rs")
)
db = os.environ["CM14_TEST_DB"]
url = urlparse(db)
if url.scheme != "mysql" or url.hostname != "127.0.0.1" or not url.path.endswith("_test"):
    raise ValueError("Use a disposable local database ending in _test")
con = pymysql.connect(
    host=url.hostname,
    port=url.port or 3306,
    user=unquote(url.username or ""),
    password=unquote(url.password or ""),
    database=url.path[1:],
    autocommit=True,
)
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
sid = "76561198012345678"
tok = secrets.token_hex(32)
uid = str(uuid.uuid4())
owner = str(uuid.uuid4())
state = {"linked": uid, "name": "SpaceMarine", "ckey": "cm14" + secrets.token_hex(6)}
ckey = "cm14" + secrets.token_hex(5)
wiz = str(uuid.uuid4())


def sql(stmt):
    with con.cursor() as c:
        c.execute(stmt)
        return c.fetchone()


sql(
    f"INSERT INTO steam_tokens(token,steam_id,expires_at) VALUES ('{tok}','{sid}',NOW()+INTERVAL 10 MINUTE);"
)


class Mock(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/api/v3/core/users/":
            assert self.headers["Authorization"] == "Bearer test-admin"
            if "attributes" in parse_qs(url.query):
                assert json.loads(parse_qs(url.query)["attributes"][0])["steam_id"] == sid
            else:
                assert parse_qs(url.query)["uuid"] == [owner]
            data = {
                "results": [
                    {
                        "pk": 1,
                        "uid": "a",
                        "uuid": owner,
                        "name": "Steam User",
                        "username": ckey,
                        "is_active": True,
                        "attributes": {"steam_id": sid, "ckey": state["ckey"], "ss14_user_id": wiz},
                    }
                ]
            }
        elif url.path == "/application/o/userinfo/":
            if self.headers["Authorization"] != "Bearer test-oidc":
                self.send_error(401)
                return
            data = {"sub": owner, "ckey": ckey, "ss14_user_id": wiz}
        elif url.path == "/api/v3/sources/user_connections/oauth/":
            assert self.headers["Authorization"] == "Bearer test-admin"
            data = {
                "results": [
                    {
                        "pk": 2,
                        "user": 1,
                        "source_obj": {"slug": "steam", "pk": "1", "name": "Steam"},
                        "identifier": "https://steamcommunity.com/openid/id/" + sid,
                    }
                ]
            }
            if state["linked"]:
                data["results"].append(
                    {
                        "pk": 3,
                        "user": 1,
                        "source_obj": {"slug": "ss14", "pk": "2", "name": "SS14"},
                        "identifier": state["linked"],
                    }
                )
        elif url.path == "/api/query/userid":
            assert not self.headers.get("Authorization")
            data = {
                "userId": state.get("wrong", parse_qs(url.query)["userid"][0]),
                "userName": state["name"],
                "createdTime": "2021-07-01T02:03:04+00:00",
            }
        elif url.path == "/stock/api/session/hasJoined":
            q = parse_qs(url.query)
            assert self.headers.get("Authorization") is None
            if q["hash"] == [state.get("stock")] and q["userId"] == [uid]:
                data = {
                    "isValid": True,
                    "userData": {"userName": state["name"], "userId": uid},
                    "connectionData": {"hwids": [], "trust": 1},
                }
            else:
                data = {"isValid": False}
        elif url.path == "/api/session/hasJoined":
            assert self.headers.get("Authorization") is None
            q = parse_qs(url.query)
            if q["userId"] == [wiz]:
                assert q.get("serverUrl") == ["ss14s://example.test/"]
                data = {
                    "isValid": True,
                    "userData": {
                        "userName": "Wizden",
                        "userId": wiz,
                        "patronTier": None,
                        "createdTime": "2024-01-01T00:00:00Z",
                    },
                    "connectionData": {"hwids": [], "trust": 1},
                }
            else:
                data = {"isValid": False}
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())


mock = ThreadingHTTPServer(("127.0.0.1", 0), Mock)
threading.Thread(target=mock.serve_forever, daemon=True).start()
base = "http://127.0.0.1:" + str(mock.server_port)


def call(route, token=None, body=None, status=200):
    req = Request(
        f"http://127.0.0.1:{port}/api/ss14auth/api/" + route,
        headers={"Content-Type": "application/json"},
        data=json.dumps(body).encode() if body is not None else None,
    )
    if token:
        req.add_header("Authorization", "SS14Auth " + token)
    try:
        resp = urlopen(req, timeout=8)
    except HTTPError as err:
        resp = err
    assert resp.status == status, (route, resp.status, resp.read())
    assert "no-store" in resp.headers.get("Cache-Control", "")
    if status == 200:
        return json.load(resp)


def check_proxy(dll, tmp, log):
    """Exercise a warm proxy across stock -> CM -> stock using a single UUID."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        listen = f"http://127.0.0.1:{sock.getsockname()[1]}"
    settings = {
        "Listen": listen,
        "AuthServers": [base + "/stock/", f"http://127.0.0.1:{port}/api/ss14auth/"],
        "TimeoutMs": 2000,
    }
    Path(tmp, "authServers.json").write_text(json.dumps(settings))
    proxy = subprocess.Popen(["dotnet", str(Path(dll).resolve())], cwd=tmp, stdout=log, stderr=log)

    def confirm(raw):
        challenge = base64.urlsafe_b64encode(raw).decode().rstrip("=")
        path = f"/api/session/hasJoined?hash={challenge}&userId={uid}"
        with urlopen(listen + path, timeout=8) as response:
            return json.load(response)

    try:
        stock = os.urandom(32)
        state["stock"] = base64.urlsafe_b64encode(stock).decode().rstrip("=")
        for _ in range(60):
            if proxy.poll() is not None:
                raise RuntimeError("Proxy failed to start")
            try:
                assert confirm(stock)["userData"]["userId"] == uid
                break
            except OSError:
                time.sleep(0.15)
        else:
            raise RuntimeError("Proxy startup timed out")
        for credential in ("steam:" + tok, "test-oidc"):
            auth = call("launch", credential, {})
            raw = os.urandom(32)
            call("session/join", auth["ticket"], {"hash": base64.b64encode(raw).decode()})
            assert confirm(raw)["userData"]["userId"] == uid
            with urlopen(listen + "/api/query/userid?userid=" + uid, timeout=8) as resp:
                assert json.load(resp)["userName"] == state["name"]
            assert confirm(stock)["userData"]["userId"] == uid
            assert not confirm(raw)["isValid"]
        print("Passed compiled proxy switch across stock, Steam and OIDC on one UUID")
    finally:
        proxy.terminate()
        proxy.wait()


def assert_ready(ready):
    try:
        response = urlopen(f"http://127.0.0.1:{port}/api/ss14auth/ready", timeout=5)
    except HTTPError as err:
        response = err
    assert response.status == (200 if ready else 503)
    assert json.load(response) == {"ready": ready}


with tempfile.TemporaryDirectory() as tmp:
    Path(tmp, "Api.toml").write_text(f"""
address="127.0.0.1"
port={port}
[databases.cmdb]
url={json.dumps(db)}
[databases.cmapi]
url={json.dumps(db)}
[authentik]
token="test-admin"
base_url="{base}"
[ss14auth]
wizden_url="{base}/"\nprofile_url="{base}/"
allowed_server_ips=["127.0.0.1"]
""")
    with open(Path(tmp) / "smoke.log", "w") as log:
        proc = subprocess.Popen([binary], cwd=tmp, stdout=log, stderr=log)
        try:
            for attempt in range(60):
                if proc.poll() is not None:
                    raise RuntimeError("API failed to start")
                try:
                    call("launch", "bad", {}, 401)
                    break
                except OSError:
                    time.sleep(0.15)
            call("launch", "steam:" + "0" * 64, {}, 401)
            print("Rejected invalid Steam and OIDC tokens")
            assert_ready(True)
            unbound = str(uuid.uuid4())
            sql(
                f"INSERT INTO ss14_identities (ckey,ss14_user_id,source) VALUES ('{unbound}','{unbound}','cm')"
            )
            try:
                assert_ready(False)
            finally:
                sql(f"DELETE FROM ss14_identities WHERE ss14_user_id='{unbound}'")
            assert_ready(True)
            call("link-status", status=401)
            for cred in ("steam:" + tok, "test-oidc"):
                assert call("link-status", cred) == {
                    "userId": uid,
                    "userName": state["name"],
                    "registered": False,
                }
            assert not sql(f"SELECT 1 FROM ss14_identities WHERE cm_user_id='{owner}'")
            assert not sql(f"SELECT 1 FROM ss14_launch_tickets WHERE ss14_user_id='{uid}'")
            print("Passed readiness, legacy guard and read-only link checks")
            for cred in ("steam:" + tok, "test-oidc"):
                auth = call("launch", cred, {})
                assert auth["userId"] == uid and auth["userName"] == state["name"]
                assert call("link-status", cred)["registered"]
                ticket = auth["ticket"]
                assert ticket.startswith("cm14_")
                h = b"\xfb\xff" + os.urandom(30)
                payload = {"hash": base64.b64encode(h).decode(), "hwid": "AAAA"}
                call("session/join", ticket, {"hash": "bad"}, 400)
                call("session/join", ticket, {"hash": payload["hash"], "hwid": "!"}, 400)
                assert call("session/join", ticket, payload)["userId"] == uid
                call("session/join", ticket, payload, 401)
                url = (
                    "session/hasJoined?hash="
                    + base64.urlsafe_b64encode(h).decode().rstrip("=")
                    + "&userId="
                )
                assert not call(url + str(uuid.uuid4()))["isValid"]
                with ThreadPoolExecutor(2) as pool:
                    res = list(pool.map(call, [url + uid] * 2))
                assert sum(r["isValid"] for r in res) == 1, res
                r = next(r for r in res if r["isValid"])
                assert r["connectionData"]["hwids"] == ["AAAA"] and r["userData"]["userId"] == uid
                assert r["userData"]["createdTime"] == "2021-07-01T02:03:04+00:00"
                assert not call(url + uid)["isValid"]
                print(
                    "Passed",
                    cred.split(":")[0],
                    "launch, join, wrong ID, replay, concurrent confirmation",
                )
            assert (
                call(url + wiz + "&serverUrl=ss14s%3A%2F%2Fexample.test%2F")["userData"]["userId"]
                == wiz
            )
            print("Passed Wizden forwarding")
            if dll := os.getenv("CM14_PROXY_DLL"):
                check_proxy(dll, tmp, log)
            expired = call("launch", "test-oidc", {})["ticket"]
            sql(
                f"UPDATE ss14_launch_tickets SET created_at=NOW()-INTERVAL 6 MINUTE WHERE ss14_user_id='{uid}';"
            )
            call("session/join", expired, payload, 401)
            print("Passed expiry")
            state["ckey"] = "new" + secrets.token_hex(6)
            assert call("launch", "test-oidc", {})["userId"] == uid
            state["wrong"] = wiz
            state["name"] = "Untrusted"
            sql(
                f"UPDATE ss14_identities SET next_check_at=NOW()-INTERVAL 1 MINUTE WHERE cm_user_id='{owner}'"
            )
            for _ in range(20):
                if sql(
                    f"SELECT next_check_at>NOW() FROM ss14_identities WHERE cm_user_id='{owner}'"
                ) == (1,):
                    break
                time.sleep(1)
            else:
                raise AssertionError("no scheduled profile check")
            assert call("launch", "test-oidc", {})["userName"] == "SpaceMarine"
            del state["wrong"]
            state["name"] = "Renamed"
            sql(
                f"UPDATE ss14_identities SET next_check_at=NOW()-INTERVAL 1 MINUTE WHERE cm_user_id='{owner}';"
            )
            for _ in range(15):
                if call("query/userid?userid=" + uid)["userName"] == "Renamed":
                    break
                time.sleep(1)
            assert call("query/userid?userid=" + uid)["userName"] == "Renamed"
            assert sql(f"SELECT old_name FROM ss14_name_history WHERE ss14_user_id='{uid}'") == (
                "SpaceMarine",
            )
            t = call("launch", "steam:" + tok, {})
            assert t["userName"] == "Renamed"
            print("Passed ckey change, periodic rename, name history, Steam/OIDC parity")
            state["linked"] = None
            call("session/join", t["ticket"], payload, 410)
            call("launch", "test-oidc", {}, 410)
            state["linked"] = wiz
            call("launch", "test-oidc", {}, 410)
            state["linked"] = uid
            assert call("launch", "test-oidc", {})["userId"] == uid
            print("Passed revocation and original relink")
            owner = str(uuid.uuid4())
            state["ckey"] = "other" + secrets.token_hex(6)
            call("link-status", "test-oidc", status=409)
            call("launch", "test-oidc", {}, 409)
            state["linked"] = None
            call("link-status", "test-oidc", status=428)
            call("launch", "test-oidc", {}, 428)
            separate = call("launch?create_cm=true", "test-oidc", {})
            assert separate["userId"] not in (uid, wiz)
            state["linked"] = wiz
            call("link-status", "test-oidc", status=423)
            assert sql(
                f"SELECT pending_user_id,suspended FROM ss14_identities WHERE cm_user_id='{owner}'"
            ) == (None, 0)
            call("launch", "test-oidc", {}, 423)
            assert sql(
                f"SELECT pending_user_id,suspended FROM ss14_identities WHERE cm_user_id='{owner}'"
            ) == (wiz, 1)
            print(
                "Passed duplicate owner rejection, no silent enrollment, explicit new profile and migration hold"
            )
            state["linked"] = str(uuid.uuid4())
            call("launch", "test-oidc", {}, 409)
            assert sql(
                f"SELECT pending_user_id,last_login_at FROM ss14_identities WHERE cm_user_id='{owner}'"
            ) == (wiz, None)
            state["linked"] = wiz
            call("launch", "test-oidc", {}, 423)
            assert sql(
                f"SELECT last_login_at IS NOT NULL FROM ss14_identities WHERE cm_user_id='{owner}'"
            ) == (1,)
            print("Passed pending redirect rejection and proof renewal")
            state["ckey"] = "other" + secrets.token_hex(6)
            owner = str(uuid.uuid4())
            call("launch", "test-oidc", {}, 409)
            state["linked"] = str(uuid.uuid4())
            state["wrong"] = uid
            call("link-status", "test-oidc", status=502)
            call("launch", "test-oidc", {}, 502)
            print("Passed reserved destination and mismatched profile rejection")
        finally:
            proc.terminate()
            proc.wait()
            mock.shutdown()
            mock.server_close()
            con.close()
