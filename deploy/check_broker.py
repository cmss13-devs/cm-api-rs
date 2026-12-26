"""No credentials or real identities needed. Run from outside the hasJoined allowlist."""

import argparse
import json
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def check(base):
    url = urlsplit(base)
    if (
        not url.hostname
        or url.username is not None
        or url.password is not None
        or url.query
        or url.fragment
        or (
            url.scheme != "https"
            and not (url.scheme == "http" and url.hostname in ("127.0.0.1", "localhost", "::1"))
        )
    ):
        raise ValueError("Use the HTTPS broker base without credentials, or a loopback test server")
    opener = build_opener(NoRedirect)
    for route, method, expected in [
        ("ready", "GET", 200),
        ("api/link-status", "GET", 401),
        ("api/identity", "GET", 401),
        ("api/launch", "POST", 401),
        (
            "api/session/hasJoined?hash=invalid&userId=00000000-0000-0000-0000-000000000000",
            "GET",
            403,
        ),
    ]:
        request = Request(
            base.rstrip("/") + "/" + route,
            headers={"User-Agent": "CM14-broker-readiness/1.0", "Accept": "application/json"},
            method=method,
            data=b"" if method == "POST" else None,
        )
        try:
            response = opener.open(request, timeout=10)
        except HTTPError as error:
            response = error
        with response:
            if response.status != expected:
                raise ValueError(f"{route} returned {response.status}, expected {expected}")
            if route == "ready" and (
                response.headers.get_content_type() != "application/json"
                or json.load(response).get("ready") is not True
            ):
                raise ValueError("Readiness must return JSON with ready=true")
            print(method, route.split("?")[0], response.status)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", help="Example https://staging.example.org/api/ss14auth/")
    try:
        check(parser.parse_args().base)
    except (ValueError, AttributeError, URLError, OSError) as error:
        sys.exit(f"Readiness failed: {error}")
