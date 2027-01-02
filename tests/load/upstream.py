"""What the load test's remote repositories pull through from, all made up: an npm registry, alike in
number and sizes to what a large front-end project locks, an OCI registry holding one image, a Maven
repository, and a Cargo registry, alike to what a large Rust workspace locks. Most npm documents are
small, a few weigh tens of megabytes, and so do a few tarballs and a few jars. Each answer takes the
time a registry across the Internet takes.

A package, a library, a crate or the image asked for as `<name>-of-<job>` is that job's own: alike in
size to `<name>`, yet with bytes of its own, so that nothing of it was ever kept.

Usage: upstream.py <port> <directory>, which also receives `packages`, a line `<package> <own|common>`
for each, once everything is made: the packages with the largest documents are common to every job."""

import base64
import hashlib
import http.server
import json
import pathlib
import random
import sys
import time

PACKAGES = 809
KB, MB = 1_000, 1_000_000
# The smallest, the deciles and quartiles, and the largest, of the documents of a sample of what such
# a project locks; and the largest documents it locks, each listed apart.
DOCUMENT_SIZES = [4 * KB, 11 * KB, 27 * KB, 102 * KB, 235 * KB, 1_800 * KB, 2_600 * KB, 5_000 * KB]
LARGEST_DOCUMENTS = [size * MB for size in (39, 25, 19, 16, 15, 12, 11, 10, 7, 7, 6, 5)]
# Chosen, not sampled: up to just under the 64 MiB Vauban reads.
TARBALL_SIZES = [1 * KB, 2 * KB, 5 * KB, 15 * KB, 60 * KB, 200 * KB, 400 * KB, 2_000 * KB]
LARGEST_TARBALLS = [size * MB for size in (60, 30, 20, 12, 8, 5, 5, 4, 3, 3)]
LIBRARIES = 300
LARGEST_JARS = [size * MB for size in (60, 30, 15, 8)]
CRATES = 624
# What a workspace of as many crates locks: its crates, then their index files.
CRATE_SIZES = [2 * KB, 10 * KB, 16 * KB, 33 * KB, 90 * KB, 214 * KB, 476 * KB, 2_000 * KB]
LARGEST_CRATES = [size * MB for size in (10, 9, 3, 3, 3, 3)]
INDEX_FILE_SIZES = [1 * KB, 2 * KB, 8 * KB, 24 * KB, 65 * KB, 151 * KB, 254 * KB, 900 * KB]
LARGEST_INDEX_FILES = [5 * MB, 1_500 * KB, 1_200 * KB]
LAYER_SIZES = [size * MB for size in (80, 40, 20, 5, 1)]
MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
SECONDS_TO_ANSWER = 0.05
BYTES_PER_SECOND = 25 * MB
SENT_AT_ONCE = 512 * KB
OWN = "-of-"
QUANTILES = [0, 0.10, 0.25, 0.50, 0.75, 0.90, 0.95, 1]


def spread(total, sizes, largest, chance):
    """`total` sizes that follow `sizes` at QUANTILES, `largest` among them, in no order."""
    count = total - len(largest)
    spread_out = list(largest)
    for rank in range(count):
        quantile = rank / (count - 1)
        above = next(i for i, known in enumerate(QUANTILES) if known >= quantile) or 1
        low, high = QUANTILES[above - 1], QUANTILES[above]
        share = (quantile - low) / (high - low)
        spread_out.append(int(sizes[above - 1] + share * (sizes[above] - sizes[above - 1])))
    chance.shuffle(spread_out)
    return spread_out


def version_document(package, version, origin, integrity):
    return {
        "name": package,
        "version": version,
        "description": "A made-up package",
        "license": "MIT",
        "repository": {"type": "git", "url": f"git+https://git.invalid/{package}.git"},
        "scripts": {name: f"node scripts/{name}.js" for name in ("build", "lint", "test", "prepare")},
        "dependencies": {f"{package}-needs-{n}": f"^{n}.0.0" for n in range(40)},
        "devDependencies": {f"{package}-builds-with-{n}": f"~{n}.1.0" for n in range(20)},
        "maintainers": [{"name": f"person-{n}", "email": f"person-{n}@people.invalid"} for n in range(5)],
        "dist": {
            "tarball": f"{origin}/{package}/-/{package}-{version}.tgz",
            "integrity": integrity,
            "fileCount": 12,
            "signatures": [{"keyid": "SHA256:made-up", "sig": "MEUCIQ" + "a" * 90}],
        },
    }


def document(package, size, origin, integrity):
    """`package`'s document, listing as many versions as it takes to weigh about `size`."""
    template = json.dumps(version_document(package, "VERSION", origin, "sha512-" + "A" * 86 + "=="))
    older = [f"0.{n}.0" for n in range(size // len(template))]
    listed = ",".join(f'"{version}":{template.replace("VERSION", version)}' for version in older)
    newest = json.dumps(version_document(package, "1.0.0", origin, integrity))
    times = json.dumps({version: "2026-01-01T00:00:00.000Z" for version in [*older, "1.0.0"]})
    return (
        f'{{"name":"{package}","dist-tags":{{"latest":"1.0.0"}},"time":{times},'
        f'"versions":{{{listed}{"," if listed else ""}"1.0.0":{newest}}}}}'
    )


def make_packages(directory, origin):
    chance = random.Random(809)
    documents = spread(PACKAGES, DOCUMENT_SIZES, LARGEST_DOCUMENTS, chance)
    tarballs = spread(PACKAGES, TARBALL_SIZES, LARGEST_TARBALLS, chance)
    made = []
    for number, (document_size, tarball_size) in enumerate(zip(documents, tarballs)):
        package = f"package-{number}"
        tarball = chance.randbytes(tarball_size)
        digest = hashlib.sha512(tarball)
        HASHED[f"{package}-1.0.0.tgz"] = digest
        integrity = integrity_of(digest)
        (directory / f"{package}-1.0.0.tgz").write_bytes(tarball)
        (directory / package).write_text(document(package, document_size, origin, integrity))
        made.append(f"{package} {'common' if document_size in LARGEST_DOCUMENTS else 'own'}\n")
    (directory / "packages.part").write_text("".join(made))


def make_image(directory):
    chance = random.Random(146)

    def blob(content, media_type):
        hashed = hashlib.sha256(content)
        digest = "sha256:" + hashed.hexdigest()
        HASHED[digest] = hashed
        (directory / digest).write_bytes(content)
        return {"mediaType": media_type, "digest": digest, "size": len(content)}

    layers = [
        blob(chance.randbytes(size), "application/vnd.oci.image.layer.v1.tar") for size in LAYER_SIZES
    ]
    config = {"architecture": "amd64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": []}}
    manifest = {
        "schemaVersion": 2,
        "mediaType": MANIFEST_TYPE,
        "config": blob(json.dumps(config).encode(), "application/vnd.oci.image.config.v1+json"),
        "layers": layers,
    }
    made = blob(json.dumps(manifest).encode(), MANIFEST_TYPE)
    (directory / "latest").write_bytes((directory / made["digest"]).read_bytes())


def make_libraries(directory):
    chance = random.Random(300)
    for number, size in enumerate(spread(LIBRARIES, TARBALL_SIZES, LARGEST_JARS, chance)):
        name = f"library-{number}"
        for file, content in ((f"{name}-1.0.0.jar", chance.randbytes(size)), (f"{name}-1.0.0.pom", pom(name))):
            HASHED[file] = hashlib.sha1(content)
            (directory / file).write_bytes(content)
            (directory / f"{file}.sha1").write_text(HASHED[file].hexdigest())


def pom(library):
    return (
        "<project><modelVersion>4.0.0</modelVersion><groupId>load</groupId>"
        f"<artifactId>{library}</artifactId><version>1.0.0</version></project>"
    ).encode()


def index_line(crate, version, checksum):
    dependencies = [
        {"name": f"{crate}-needs-{n}", "req": f"^{n}", "features": [], "optional": False,
         "default_features": True, "target": None, "kind": "normal"}
        for n in range(5)
    ]
    line = {"name": crate, "vers": version, "deps": dependencies, "cksum": checksum, "features": {}, "yanked": False}
    return json.dumps(line) + "\n"


def make_crates(directory, origin):
    chance = random.Random(624)
    crates = spread(CRATES, CRATE_SIZES, LARGEST_CRATES, chance)
    index_files = spread(CRATES, INDEX_FILE_SIZES, LARGEST_INDEX_FILES, chance)
    for number, (crate_size, index_file_size) in enumerate(zip(crates, index_files)):
        crate = f"crate-{number}"
        content = chance.randbytes(crate_size)
        HASHED[f"{crate}-1.0.0.crate"] = hashlib.sha256(content)
        (directory / f"{crate}-1.0.0.crate").write_bytes(content)
        older = index_line(crate, "VERSION", "0" * 64)
        lines = [older.replace("VERSION", f"0.{n}.0") for n in range(index_file_size // len(older))]
        lines.append(index_line(crate, "1.0.0", HASHED[f"{crate}-1.0.0.crate"].hexdigest()))
        (directory / crate).write_text("".join(lines))
    (directory / "config.json").write_text(json.dumps({"dl": f"{origin}/crates/{{crate}}-{{version}}.crate"}))


def integrity_of(digest):
    return "sha512-" + base64.b64encode(digest.digest()).decode()


# What every file made hashes to: a job's own ends in the job's name, so its hash goes on from there.
HASHED = {}
# The layers of the images of one job alone, once its manifest was asked for: the file each is made from,
# and its ending.
OWN_BLOBS = {}


def hashed_with(file, ending):
    digest = HASHED[file].copy()
    digest.update(ending)
    return digest


def own_manifest(directory, job):
    manifest = json.loads((directory / "latest").read_bytes())
    for layer in manifest["layers"]:
        made_from, ending = layer["digest"], job.encode()
        layer["digest"] = "sha256:" + hashed_with(made_from, ending).hexdigest()
        layer["size"] += len(ending)
        OWN_BLOBS[layer["digest"]] = (made_from, ending)
    return json.dumps(manifest).encode()


def asked_for(directory, path):
    """What answers `path`: a file made, or none, and the bytes that follow it."""
    name = path.rsplit("/", 1)[1]
    if name in OWN_BLOBS:
        made_from, ending = OWN_BLOBS[name]
        return directory / made_from, ending
    if "/manifests/" in path and OWN in path:
        return None, own_manifest(directory, path.split(OWN)[1].split("/")[0])
    if OWN not in name:
        return directory / name, b""
    common, rest = name.split(OWN, 1)
    job, version, kind = rest.partition("-1.0.0")
    file, ending = f"{common}-1.0.0{kind.removesuffix('.sha1')}", job.encode()
    if not version and common.startswith("crate-"):
        crate = f"{common}-1.0.0.crate"
        checksum, own = HASHED[crate].hexdigest(), hashed_with(crate, ending).hexdigest()
        index_file = (directory / common).read_bytes()
        return None, index_file.replace(checksum.encode(), own.encode()).replace(common.encode(), name.encode())
    if not version:
        integrity = integrity_of(HASHED[f"{common}-1.0.0.tgz"]).encode()
        own = integrity_of(hashed_with(f"{common}-1.0.0.tgz", ending)).encode()
        document = (directory / common).read_bytes()
        return None, document.replace(integrity, own).replace(common.encode(), name.encode())
    if kind in (".pom", ".pom.sha1"):
        content = pom(f"{common}{OWN}{job}")
        return None, content if kind == ".pom" else hashlib.sha1(content).hexdigest().encode()
    if kind.endswith(".sha1"):
        return None, hashed_with(file, ending).hexdigest().encode()
    return directory / file, ending


class Registry(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    directory = None

    def do_GET(self):
        time.sleep(SECONDS_TO_ANSWER)
        file, ending = asked_for(self.directory, self.path)
        if file and not file.is_file():
            self.send_error(404)
            return
        size = file.stat().st_size if file else 0
        self.send_response(200)
        if "/manifests/" in self.path:
            self.send_header("Content-Type", MANIFEST_TYPE)
        self.send_header("Content-Length", str(size + len(ending)))
        self.end_headers()
        if self.command == "HEAD":
            return
        self.wfile.flush()
        started = time.monotonic()
        if file:
            with file.open("rb") as content:
                for sent in range(0, size, SENT_AT_ONCE):
                    self.connection.sendfile(content, sent, min(SENT_AT_ONCE, size - sent))
                    time.sleep(max(0, started + sent / BYTES_PER_SECOND - time.monotonic()))
        for sent in range(0, len(ending), SENT_AT_ONCE):
            self.wfile.write(ending[sent : sent + SENT_AT_ONCE])
            time.sleep(max(0, started + (size + sent) / BYTES_PER_SECOND - time.monotonic()))

    def do_HEAD(self):
        self.do_GET()

    def log_message(self, *_):
        pass


class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 1024

    def handle_error(self, *_):
        """A serve that is killed resets its connections: what it was asked tells it, not this."""


port, directory = int(sys.argv[1]), pathlib.Path(sys.argv[2])
Registry.directory = directory
server = Server(("127.0.0.1", port), Registry)
make_packages(directory, f"http://127.0.0.1:{port}")
make_image(directory)
make_libraries(directory)
make_crates(directory, f"http://127.0.0.1:{port}")
(directory / "packages.part").rename(directory / "packages")
server.serve_forever()
