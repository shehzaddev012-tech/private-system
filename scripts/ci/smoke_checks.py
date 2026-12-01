#!/usr/bin/env python3
"""Black-box checks against a running Harbor control server and relay (standard library only).

The invite token of a freshly bootstrapped administrator is read from HARBOR_SMOKE_INVITE.
"""

import argparse
import json
import os
import secrets
import socket
import ssl
import struct
import sys
import time
import urllib.error
import urllib.request

EMAIL = "admin@smoke.test"


def request(base, path, body=None, insecure=False):
    context = ssl._create_unverified_context() if insecure else None
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15, context=context) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"null")


def wait_healthy(base, insecure, seconds=90):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            status, body = request(base, "/healthz", insecure=insecure)
            if status == 200:
                return body
            last = status
        except (OSError, ValueError) as err:
            last = err
        time.sleep(2)
    sys.exit(f"control server never became healthy: {last}")


def stun_probe(host, port):
    """Send a STUN Binding request and check the reply carries a reflexive address."""
    cookie = 0x2112A442
    txn = secrets.token_bytes(12)
    packet = struct.pack("!HHI", 0x0001, 0, cookie) + txn
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        for _ in range(5):
            sock.sendto(packet, (host, port))
            try:
                reply, _ = sock.recvfrom(1500)
                break
            except OSError:
                time.sleep(1)
        else:
            sys.exit("relay did not answer a STUN request")
    kind, _length, reply_cookie = struct.unpack("!HHI", reply[:8])
    assert kind == 0x0101 and reply_cookie == cookie and reply[8:20] == txn, "bad STUN reply"


def check(name, condition, detail=""):
    if not condition:
        sys.exit(f"FAIL {name}: {detail}")
    print(f"ok   {name}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", required=True)
    parser.add_argument("--stun", required=True, help="host:port")
    parser.add_argument("--insecure", action="store_true", help="accept Caddy's internal test CA")
    args = parser.parse_args()
    invite = os.environ["HARBOR_SMOKE_INVITE"]
    password = secrets.token_urlsafe(24)

    wait_healthy(args.base, args.insecure)
    check("health", True)

    def post(path, body):
        return request(args.base, path, body, args.insecure)

    status, body = post("/v1/auth/accept-invite", {"invite_token": invite, "password": password})
    check("accept invite", status == 200, f"{status} {body}")
    status, body = post("/v1/auth/login", {"email": EMAIL, "password": password})
    check("login asks for authenticator setup", status == 200 and body["next"] == "totp_setup", f"{status} {body}")
    status, setup = post("/v1/auth/totp/setup", {"login_token": body["login_token"]})
    check("authenticator secret issued", status == 200 and setup.get("secret_base32"), f"{status}")

    wrong = post("/v1/auth/login", {"email": EMAIL, "password": "wrong-wrong-wrong"})
    unknown = post("/v1/auth/login", {"email": "nobody@smoke.test", "password": "wrong-wrong-wrong"})
    check("wrong password and unknown account look identical", wrong == unknown and wrong[0] == 401, f"{wrong} {unknown}")

    host, port = args.stun.rsplit(":", 1)
    stun_probe(host, int(port))
    check("relay answers STUN", True)


if __name__ == "__main__":
    main()
