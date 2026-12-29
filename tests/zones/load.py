#!/usr/bin/env python3
"""Pulls an image without pause while serve is replaced: over kept, new and slow connections.

Usage: load.py <base-url> <repository> <reference> <seconds>, credentials in VAUBAN_SOAK_PRINCIPAL and
VAUBAN_SOAK_TOKEN. Every byte is checked by digest. A request nobody answered on a connection kept idle is
sent again once on a new one, as every client does, and counted as such. Exits 1 on any failed pull.
"""
import base64, hashlib, http.client, json, os, socket, sys, threading, time, urllib.parse

base, repository, reference, seconds = sys.argv[1:5]
host = urllib.parse.urlsplit(base).netloc
end = time.monotonic() + float(seconds)
basic = base64.b64encode(f"{os.environ['VAUBAN_SOAK_PRINCIPAL']}:{os.environ['VAUBAN_SOAK_TOKEN']}".encode()).decode()
ACCEPT = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
counts, failures, lock = {}, [], threading.Lock()


def count(name):
    with lock:
        counts[name] = counts.get(name, 0) + 1


def fetch(connection, path, headers, pause=0.0):
    connection.request("GET", path, headers=headers)
    response = connection.getresponse()
    if not pause:
        return response, response.read()
    body = bytearray()
    while chunk := response.read(64 * 1024):
        body += chunk
        time.sleep(pause)
    if response.length:
        raise http.client.IncompleteRead(bytes(body), response.length)
    return response, bytes(body)


class Bearer:
    def __init__(self):
        self.value, self.minted, self.lock = None, 0.0, threading.Lock()

    def headers(self):
        with self.lock:
            if self.value is None or time.monotonic() - self.minted > 120:
                connection = http.client.HTTPConnection(host, timeout=30)
                response, body = fetch(connection, "/v2/token", {"authorization": f"Basic {basic}"})
                if response.status != 200:
                    raise RuntimeError(f"the token was answered {response.status}")
                self.value, self.minted = json.loads(body)["token"], time.monotonic()
                connection.close()
            return {"authorization": f"Bearer {self.value}", "accept": ACCEPT}


bearer = Bearer()
_, manifest = fetch(http.client.HTTPConnection(host, timeout=30), f"/v2/{repository}/manifests/{reference}", bearer.headers())
described = json.loads(manifest)
blobs = [described["config"]["digest"], *(layer["digest"] for layer in described["layers"])]
targets = [(f"/v2/{repository}/manifests/{reference}", "sha256:" + hashlib.sha256(manifest).hexdigest())]
targets += [(f"/v2/{repository}/blobs/{digest}", digest) for digest in blobs]


def connect(slow):
    connection = http.client.HTTPConnection(host, timeout=60)
    connection.connect()
    if slow:
        connection.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32 * 1024)
    return connection


def pull(kind):
    connection, used, turn = None, False, 0
    while time.monotonic() < end:
        path, digest = targets[-1] if kind == "slow" else targets[turn % len(targets)]
        turn += 1
        try:
            headers = bearer.headers()
            if connection is None:
                connection, used = connect(kind == "slow"), False
            try:
                response, body = fetch(connection, path, headers, 0.15 if kind == "slow" else 0.0)
            except (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError):
                if not used:
                    raise
                count("asked again after an idle connection closed")
                connection.close()
                connection, used = connect(False), False
                response, body = fetch(connection, path, headers)
            used = True
            if response.status != 200:
                raise RuntimeError(f"answered {response.status}")
            if "sha256:" + hashlib.sha256(body).hexdigest() != digest:
                raise RuntimeError("came back wrong")
            count(f"{kind} pulls")
            if kind == "new" or response.will_close:
                connection.close()
                connection = None
        except Exception as error:  # every failure is reported, whatever it is
            with lock:
                failures.append(f"{time.strftime('%H:%M:%S')} {kind} {path}: {type(error).__name__} {error}")
            if connection:
                connection.close()
            connection = None
        time.sleep(0.05)


threads = [threading.Thread(target=pull, args=(kind,)) for kind in ["kept"] * 3 + ["new"] * 3 + ["slow"] * 3]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
print(", ".join(f"{number} {name}" for name, number in sorted(counts.items())))
for failure in failures[:20]:
    print("FAIL", failure)
print(f"{len(failures)} failed pulls")
sys.exit(1 if failures or not all(counts.get(f"{kind} pulls") for kind in ("kept", "new", "slow")) else 0)
