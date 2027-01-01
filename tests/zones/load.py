#!/usr/bin/env python3
"""Pulls an image and pushes new ones without pause while serve is replaced: pulls over kept, new and slow connections.

Usage: load.py <base-url> <repository> <reference> <stop-file> <pushed-file>, credentials in VAUBAN_SOAK_PRINCIPAL and
VAUBAN_SOAK_TOKEN, until the stop file exists. Every byte is checked by digest. An image pushed is read back at once, and
every image the pushed file names is read again at the end. A pull nobody answered on a connection kept idle is sent again
once on a new one, as every client does, and counted as such. Exits 1 on any failure.
"""
import base64, gzip, hashlib, http.client, io, json, os, socket, sys, tarfile, threading, time, urllib.parse

base, repository, reference, stop_file, pushed_file = sys.argv[1:6]
host = urllib.parse.urlsplit(base).netloc
basic = base64.b64encode(f"{os.environ['VAUBAN_SOAK_PRINCIPAL']}:{os.environ['VAUBAN_SOAK_TOKEN']}".encode()).decode()
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
ACCEPT = f"{MANIFEST}, application/vnd.docker.distribution.manifest.v2+json"
counts, failures, lock = {}, [], threading.Lock()


def digest_of(content):
    return "sha256:" + hashlib.sha256(content).hexdigest()


def fail(what, error):
    with lock:
        failures.append(f"{time.strftime('%H:%M:%S')} {what}: {type(error).__name__} {error}")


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
                response, body = fetch(connection, f"/v2/token?scope=repository:{repository}:pull,push", {"authorization": f"Basic {basic}"})
                if response.status != 200:
                    raise RuntimeError(f"the token was answered {response.status}")
                self.value, self.minted = json.loads(body)["token"], time.monotonic()
                connection.close()
            return {"authorization": f"Bearer {self.value}", "accept": ACCEPT}


bearer = Bearer()
_, manifest = fetch(http.client.HTTPConnection(host, timeout=30), f"/v2/{repository}/manifests/{reference}", bearer.headers())
described = json.loads(manifest)
blobs = [described["config"]["digest"], *(layer["digest"] for layer in described["layers"])]
targets = [(f"/v2/{repository}/manifests/{reference}", digest_of(manifest))]
targets += [(f"/v2/{repository}/blobs/{digest}", digest) for digest in blobs]


def connect(slow):
    connection = http.client.HTTPConnection(host, timeout=60)
    connection.connect()
    if slow:
        connection.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32 * 1024)
    return connection


def pull(kind):
    connection, used, turn = None, False, 0
    while not os.path.exists(stop_file):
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
            if digest_of(body) != digest:
                raise RuntimeError("came back wrong")
            count(f"{kind} pulls")
            if kind == "new" or response.will_close:
                connection.close()
                connection = None
        except Exception as error:  # every failure is reported, whatever it is
            fail(f"{kind} {path}", error)
            if connection:
                connection.close()
            connection = None
        time.sleep(0.05)


def send(method, path, body, content_type, expected, slow=False):
    connection = http.client.HTTPConnection(host, timeout=60)
    try:
        connection.putrequest(method, path)
        for name, value in {**bearer.headers(), "content-type": content_type, "content-length": str(len(body))}.items():
            connection.putheader(name, value)
        connection.endheaders()
        piece = len(body) // 24 + 1 if slow else len(body) + 1
        for start in range(0, len(body), piece):
            connection.send(body[start:start + piece])
            time.sleep(0.5 if slow else 0)
        response = connection.getresponse()
        answer = response.read()
        if response.status != expected:
            raise RuntimeError(f"{method} {path} answered {response.status} {answer[:200]!r}")
        return response
    finally:
        connection.close()


def image(tag, size):
    """An image of one layer of `size` random bytes, with a package work reads."""
    files = {"etc/os-release": b"ID=alpine\nVERSION_ID=3.18.0\n",
             "lib/apk/db/installed": b"P:musl\nV:1.2.3-r4\nA:x86_64\nL:MIT\n\n",
             "random": os.urandom(size)}
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w") as archive:
        for name, content in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(content)
            archive.addfile(entry, io.BytesIO(content))
    compressed = gzip.compress(layer.getvalue(), 1)
    config = json.dumps({"architecture": "amd64", "os": "linux", "config": {"Labels": {"tag": tag}},
                         "rootfs": {"type": "layers", "diff_ids": [digest_of(layer.getvalue())]}}).encode()
    described = {"schemaVersion": 2, "mediaType": MANIFEST,
                 "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": digest_of(config), "size": len(config)},
                 "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": digest_of(compressed), "size": len(compressed)}]}
    return config, compressed, json.dumps(described).encode()


def read_back(tag, *digests):
    for path, digest in zip([f"manifests/{tag}", *(f"blobs/{digest}" for digest in digests[1:])], digests):
        connection = http.client.HTTPConnection(host, timeout=60)
        response, body = fetch(connection, f"/v2/{repository}/{path}", bearer.headers())
        connection.close()
        if response.status != 200:
            raise RuntimeError(f"{path} answered {response.status}")
        if digest_of(body) != digest:
            raise RuntimeError(f"{path} came back wrong")


def push(kind):
    slow = kind == "slow"
    while not os.path.exists(stop_file):
        tag = f"{kind}-{time.time_ns()}"
        try:
            config, layer, manifest = image(tag, 400_000 if slow else 60_000)
            for blob in (config, layer):
                opened = send("POST", f"/v2/{repository}/blobs/uploads/", b"", "application/octet-stream", 202)
                location = urllib.parse.urlsplit(opened.getheader("location"))
                query = "&".join(filter(None, [location.query, f"digest={urllib.parse.quote(digest_of(blob))}"]))
                send("PUT", f"{location.path}?{query}", blob, "application/octet-stream", 201, slow and blob is layer)
            send("PUT", f"/v2/{repository}/manifests/{tag}", manifest, MANIFEST, 201)
            digests = [digest_of(manifest), digest_of(config), digest_of(layer)]
            with lock, open(pushed_file, "a") as pushed:
                pushed.write(" ".join([tag, *digests]) + "\n")
            read_back(tag, *digests)
            count(f"{kind} pushes")
        except Exception as error:  # every failure is reported, whatever it is
            fail(f"push {tag}", error)
        time.sleep(1)


threads = [threading.Thread(target=pull, args=(kind,)) for kind in ["kept"] * 3 + ["new"] * 3 + ["slow"] * 3]
threads += [threading.Thread(target=push, args=(kind,)) for kind in ("new", "new", "slow")]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
for line in open(pushed_file) if os.path.exists(pushed_file) else []:
    try:
        read_back(*line.split())
        count("images read again")
    except Exception as error:  # every failure is reported, whatever it is
        fail(f"reading {line.split()[0]} again", error)
print(", ".join(f"{number} {name}" for name, number in sorted(counts.items())))
for failure in failures[:20]:
    print("FAIL", failure)
print(f"{len(failures)} failed")
wanted = ("kept pulls", "new pulls", "slow pulls", "new pushes", "slow pushes")
sys.exit(1 if failures or not all(counts.get(name) for name in wanted) else 0)
