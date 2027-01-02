# Vauban

Supply chain and registry — OCI, npm and Maven, with policy enforced at promotion and on the pull
path. This chart installs one release of it:

| Workload | Kind | Runs |
| --- | --- | --- |
| `serve` | Deployment | the API at `/api` and, once `registry.enabled`, the OCI registry at `/v2` |
| `web` | Deployment | the web interface, a static server for every other path |
| `work` | Deployment | delivers the outbox to the parts that react to it, once `serve.databaseSecret` is named |
| `maintain` | CronJob | garbage collection, retention, session purge and advisory feeds, while the registry is on |
| `migrate` | Job, a `pre-install` and `pre-upgrade` hook | checks the database, then migrates it, before any pod starts |

The two `serve` of 512 MiB it installs by default take up to 20 CI jobs at once. As load tested, each job
installs about 800 npm packages and 300 Maven libraries, pulls an image and pushes one, and 30% of what
it asks for was never asked before. Load tested on one machine, they also take 20 when each job fetches
about 600 crates as well.

The chart ships no database and no object store. It needs:

- Kubernetes 1.30 or later; with `gateway.enabled`, the Gateway API (`gateway.networking.k8s.io/v1`), on
  what its release and your controller ask for if that is more recent; the
  Prometheus Operator's CRDs only with `monitoring.*`.
- PostgreSQL 14 or later, prepared once with three roles and a schema.
- An S3-compatible store and its bucket, for the registry. It must be read-after-write consistent,
  as Garage and S3 are: an object just written is read back.
- A Gateway API controller, or an ingress controller on a cluster without one, that terminates TLS in
  front of it.

## Versions

The chart is published at `oci://ghcr.io/mongecorp/charts/vauban`. A version tag `vX.Y.Z`
publishes chart `X.Y.Z` and both images under that same version; every commit on `main` publishes
`X.Y.Z-main.N`, or `X.Y.Z-rc.C.main.N` once `X.Y.Z` has a candidate, kept two days, or longer while it is
among the ten newest. The chart's version names the images it installs: install a chart version, never an
image tag of your own. To follow a line, give Helm a range: `--version '~1.0'` takes its newest fix,
`--version '^1'` its newest minor, and neither takes a candidate.

The images `ghcr.io/mongecorp/vauban` and `vauban-web` also carry `X.Y`, `X` and `latest`, each on the
newest final version of its line. They are for a look at an image, not for an install: they move, and a
candidate never moves them.

What runs says its version and the commit it was built from:

```sh
kubectl -n vauban exec deployment/vauban-serve -- vauban --version
```

The images hold what they run and nothing else: no shell, no package manager. To look into a pod, attach the
`-debug` image of the same tag, which adds a shell, `curl`, `dig` and `openssl`; the pod isn't restarted:

```sh
pod=$(kubectl -n vauban get pod -l app.kubernetes.io/component=serve -o name | head -1)
image=$(kubectl -n vauban get "$pod" -o jsonpath='{.spec.containers[0].image}')
kubectl -n vauban debug "$pod" -it --image="$image-debug" --target=serve --profile=restricted -- sh
```

A pod that doesn't stay up long enough can run its debug image instead: add `-debug` to
`image.tag`.

## Installing

`examples/first-install.yaml` is a complete first install: the web interface, sign-in and the
registry behind a Gateway of the chart's own. The steps below create everything it names, but the
GatewayClass, which the cluster's Gateway controller brings: name yours in `gateway.className`. To use a
Gateway you already run, name it in `gateway.parentRef` instead; on a cluster without the Gateway API,
replace `gateway` by `ingress`, with the same `className`, `host` and `tlsSecret`.

**1. Prepare PostgreSQL.** Whoever administers the database creates three login roles and one schema, once:

| Role | Holds | Its URL goes in |
| --- | --- | --- |
| `vauban_migration` | owns the schema: the only role with DDL | `migrate.databaseSecret` |
| `vauban_app` | reads and writes what each migration grants it, nothing more | `serve.databaseSecret` |
| `vauban_audit_writer` | inserts and reads the audit record, and cannot change it | `registry.auditDatabaseSecret` |

```sql
CREATE ROLE vauban_migration    LOGIN PASSWORD '…';
CREATE ROLE vauban_app          LOGIN PASSWORD '…';
CREATE ROLE vauban_audit_writer LOGIN PASSWORD '…';

CREATE SCHEMA vauban AUTHORIZATION vauban_migration;

-- Vauban never names its schema in a query.
ALTER ROLE vauban_migration    SET search_path = vauban;
ALTER ROLE vauban_app          SET search_path = vauban;
ALTER ROLE vauban_audit_writer SET search_path = vauban;

GRANT USAGE ON SCHEMA vauban TO vauban_app;
```

The audit writer gets its access from the migration that creates the audit record. An operator that creates
roles for you, such as CloudNativePG, can create the three with their passwords, but not set their
`search_path` or grant on the schema: run those statements once, as a superuser, after it has.

The migrate hook's preflight refuses to migrate until all of it is there, and names every gap at once.

PostgreSQL must take 200 connections: set its `max_connections`, 100 by default. More replicas, or
autoscaling, need more: the chart refuses an install that needs more than `database.maxConnections` says, and
keeps `database.otherConnections` of them for your administration, monitoring and backups.
[Autoscaling](#autoscaling), which is recommended, needs 285.

**2. Create the Secrets.** Each database Secret holds that role's URL under the key `uri`; add
`?sslmode=verify-full` to check the server's certificate:

```sh
kubectl create namespace vauban

kubectl -n vauban create secret generic vauban-db-migration \
  --from-literal=uri='postgres://vauban_migration:…@db.example.com:5432/vauban?sslmode=verify-full'
kubectl -n vauban create secret generic vauban-db-app \
  --from-literal=uri='postgres://vauban_app:…@db.example.com:5432/vauban?sslmode=verify-full'
kubectl -n vauban create secret generic vauban-db-audit \
  --from-literal=uri='postgres://vauban_audit_writer:…@db.example.com:5432/vauban?sslmode=verify-full'

# The operator's principal, created at first start and never overwritten.
kubectl -n vauban create secret generic vauban-bootstrap \
  --from-literal=name=operator --from-literal=password="$(openssl rand -base64 24)"

# The keys one-time-code secrets are encrypted under, and the keys /v2/token signs with.
kubectl -n vauban create secret generic vauban-totp-keys \
  --from-literal=keys="$(date +%Y-%m)=$(openssl rand -base64 32)"
kubectl -n vauban create secret generic vauban-token-signing \
  --from-literal=keys="$(date +%Y-%m)=$(openssl rand -base64 32)"

# The store's credentials.
kubectl -n vauban create secret generic vauban-s3 \
  --from-literal=access-key-id=… --from-literal=secret-access-key=…

# Only if the registry asks you to sign in: what the cluster pulls the images with, named in imagePullSecrets.
kubectl -n vauban create secret docker-registry ghcr-pull \
  --docker-server=ghcr.io --docker-username=… --docker-password=…

# The certificate the Gateway presents, unless a cert-manager Certificate writes this Secret.
kubectl -n vauban create secret tls vauban-tls --cert=tls.crt --key=tls.key
```

**3. Verify the chart,** after `helm registry login ghcr.io` if the registry asks you to sign in, here and in step 4.
Argo CD reads the chart with a repository Secret of its own instead. The chart is signed keyless by the
`ci` workflow of Vauban's repository:

```sh
cosign verify \
  --certificate-identity-regexp '^https://github\.com/mongecorp/vauban/\.github/workflows/ci\.yml@refs/(heads/main|tags/v[0-9].*)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/mongecorp/charts/vauban:<version>
```

The images verify the same way, and everything verifies offline too:
[Verifying what you install](#verifying-what-you-install).

**4. Install.** Take the example, replace every `example.com` and the store's settings with
your own, and declare your repositories in `registry.repositories`: a declaration with the
`enforce` rule refuses pulls by policy from the first start, and one without it leaves that to the
screen. The declare hook Job applies the list once per install or upgrade, after the rollout: a
new repository answers 404 until the Job completes, and a Job that fails, as when a repository is
declared as another kind, leaves the previous declaration in place and fails the release
(`kubectl -n vauban logs job/vauban-declare`). After a success, the same command names what was
declared, retired and returned to service: the Job stays until the next one replaces it, and
`helm uninstall` leaves it behind. A repository left out of the list is retired, never
deleted: it keeps what it holds and still serves pulls, but refuses pushes, deletions and
promotions, and declaring it again returns it to service. Its grants stay as they were; whether
retiring should take them back is an open question. An emptied list applies nothing, so that one
left out by mistake retires nothing: every repository stays as last declared. Then install:

```sh
helm pull oci://ghcr.io/mongecorp/charts/vauban --version <version> --untar
cp vauban/examples/first-install.yaml values.yaml   # then edit it
helm upgrade --install vauban oci://ghcr.io/mongecorp/charts/vauban --version <version> \
  --namespace vauban --values values.yaml
```

The migrate hook runs first; if the preflight finds a gap, the install stops and its log says
what is missing (`kubectl -n vauban logs job/vauban-migrate`): mend it, and run the same command
again. Once the pods are ready, sign in at `https://<gateway.host>` as the operator's principal.

`maintain` runs at the seventeenth minute of each hour, and its first run downloads the advisories. Until it ends
nothing is found, so start it now rather than wait. It takes a few minutes, and may overlap the hourly run: both
end, and leave the same advisories.

```sh
kubectl -n vauban create job first-advisories --from=cronjob/vauban-maintain
kubectl -n vauban wait --for=condition=complete job/first-advisories --timeout=30m &&
  kubectl -n vauban delete job first-advisories
```

## Verifying what you install

Every image and chart that `main` or a version tag of Vauban's repository publishes is signed
keyless by its `ci` workflow, its CycloneDX SBOM and SLSA provenance attached as OCI referrers. The chart's
SBOM names the images it installs, by digest. Each verifies with egress blocked, as CI checks after every
publish, with cosign 3.1.7 or later and Sigstore's trusted root, here the one a release carries:

```sh
curl -fsSO https://raw.githubusercontent.com/mongecorp/vauban/v<version>/scripts/release/trusted_root.json
cosign verify --trusted-root trusted_root.json \
  --certificate-identity-regexp '^https://github\.com/mongecorp/vauban/\.github/workflows/ci\.yml@refs/(heads/main|tags/v[0-9].*)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/mongecorp/vauban@sha256:…
```

`cosign verify-attestation`, with the same flags and `--type cyclonedx` or
`--type slsaprovenance1`, checks the SBOM and the provenance. Offline, cosign still reads the
referrers from a registry: copy the artefact with them (`oras copy --include-referrers`) into the mirror.

A release's page also offers the chart as a file, `vauban-<version>.tgz`, with its signature
(`.sigstore.json`) and its provenance (`.intoto.jsonl`) beside it. Those verify with no registry at all:

```sh
cosign verify-blob --trusted-root trusted_root.json --bundle vauban-<version>.tgz.sigstore.json \
  --certificate-identity https://github.com/mongecorp/vauban/.github/workflows/ci.yml@refs/tags/v<version> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  vauban-<version>.tgz
```

`cosign verify-blob-attestation --type slsaprovenance1`, with the same flags and the `.intoto.jsonl` as its
bundle, checks the provenance.

`trusted_root.json` is Sigstore's public-good trusted root, as published in `sigstore/root-signing`
(`targets/trusted_root.json`) on 2026-12-06. Its sha256 is
`6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66`. Sigstore rotates it, and a later
release carries the newer one.

**SLSA Build Level 1, as built.** Provenance exists for every artefact, generated and signed by
the `publish` or `release` job on a GitHub-hosted runner. Level 2 asks the build platform to
generate it from the build itself: the job builds the images and signs the provenance, but the
provenance is written by the job's own recipe, not by the platform.

## Installing without a way out to the internet

Carry in four things, from a machine that reaches the internet, then install by the
[steps above](#installing) from what you carried. With
[oras](https://oras.land) 1.5 or later, [cosign](https://github.com/sigstore/cosign) 3.1.7 or later and curl:

**1. Gather,** signed in to the registry if it asks you to. The two images, the `-debug` one that fills a
volume in step 3, and the chart, with their signatures, SBOMs and provenances, the root those signatures are
checked against, and the advisories:

```sh
VERSION=1.0.0-rc.4
for artefact in vauban:$VERSION vauban:$VERSION-debug vauban-web:$VERSION charts/vauban:$VERSION; do
  oras copy --include-referrers "ghcr.io/mongecorp/$artefact" --to-oci-layout "$artefact"
done
curl -fsSO "https://raw.githubusercontent.com/mongecorp/vauban/v$VERSION/scripts/release/trusted_root.json"
for feed in Debian Alpine npm Maven crates.io; do
  curl -fsS --create-dirs -o "feeds/$feed/all.zip" \
    "https://osv-vulnerabilities.storage.googleapis.com/$feed/all.zip"
done
```

Carry all it made to the other side: `vauban/`, `vauban-web/`, `charts/`, `trusted_root.json` and `feeds/`. The
advisories aren't signed, so compare what `sha256sum feeds/*/all.zip` says on both sides.

**2. Fill your registry,** on the other side, signed in to it if it asks you to, and verify there what you
carried. If that registry is a Vauban, copy into a repository that doesn't enforce policy yet, read its
enforcement preview, then turn enforcement on:

```sh
VERSION=1.0.0-rc.4
REGISTRY=registry.example.com/mongecorp
for artefact in vauban:$VERSION vauban:$VERSION-debug vauban-web:$VERSION charts/vauban:$VERSION; do
  oras copy --include-referrers --from-oci-layout "$artefact" "$REGISTRY/$artefact"
  cosign verify --trusted-root trusted_root.json \
    --certificate-identity "https://github.com/mongecorp/vauban/.github/workflows/ci.yml@refs/tags/v$VERSION" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$REGISTRY/$artefact"
done
```

**3. Prepare the namespace** by steps 1 and 2 [above](#installing). If your registry asks for a sign-in, keep one
there for the cluster; if not, leave `imagePullSecrets` out below:

```sh
kubectl -n vauban create secret docker-registry vauban-pull \
  --docker-server=registry.example.com --docker-username=… --docker-password=…
```

Then give the advisories a volume, larger if you name more feeds than these four. A pod of Vauban's own image,
in its `-debug` variant, copies them. As `feeds.yaml`:

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata: { name: vauban-feeds, namespace: vauban }
spec:
  accessModes: [ReadWriteOnce]
  resources: { requests: { storage: 2Gi } }
---
apiVersion: v1
kind: Pod
metadata: { name: feeds, namespace: vauban }
spec:
  securityContext: { runAsNonRoot: true, runAsUser: 65532, fsGroup: 65532 }
  imagePullSecrets: [{ name: vauban-pull }]
  containers:
    - name: feeds
      image: registry.example.com/mongecorp/vauban:1.0.0-rc.4-debug
      command: [sleep, infinity]
      volumeMounts: [{ name: feeds, mountPath: /feeds }]
  volumes: [{ name: feeds, persistentVolumeClaim: { claimName: vauban-feeds } }]
```

```sh
kubectl apply -f feeds.yaml
kubectl -n vauban wait --for=condition=Ready pod/feeds --timeout=5m
kubectl -n vauban cp feeds/. feeds:/feeds
kubectl -n vauban delete pod feeds
```

**4. Install** with the example, changed in three places: `image.registry` names your registry, with
its sign-in, `mirrorClaim` takes the place of `source`, and no repository names a registry you can't reach:

```yaml
image:
  registry: registry.example.com/mongecorp
imagePullSecrets: [{ name: vauban-pull }]
maintain:
  advisories:
    feeds: [Debian, Alpine, npm, Maven, crates.io]
    mirrorClaim: vauban-feeds
```

```sh
helm upgrade --install vauban oci://registry.example.com/mongecorp/charts/vauban --version $VERSION \
  --namespace vauban --values values.yaml
kubectl -n vauban create job first-advisories --from=cronjob/vauban-maintain
kubectl -n vauban wait --for=condition=complete job/first-advisories --timeout=30m &&
  kubectl -n vauban delete job first-advisories
```

Then push an image: its findings are listed seconds later, and its verdict with them.

**Keep it up to date.** Nothing renews by itself what you carried in:

| What | When | How |
| --- | --- | --- |
| The advisories | as often as you want verdicts to follow them | gather every feed again and carry them in, then copy them all as below |
| Vauban | at each release | steps 1, 2 and 4 with its version |
| The trusted root of the signatures on your own images | when Sigstore changes it | [Renewing the trusted root](https://monge.build/vauban/docs/operate/trusted-root) |

Copy the advisories while `maintain` is suspended, so that no run reads a file half copied. If a tool such as
Argo CD keeps the cluster to what Git says, pause its sync first, as
[for a backup](https://monge.build/vauban/docs/operate/backup-and-restore): it would undo the `suspend`.

```sh
kubectl -n vauban patch cronjob vauban-maintain -p '{"spec":{"suspend":true}}'
kubectl -n vauban get jobs   # wait for a maintain Job still running to end
kubectl apply -f feeds.yaml
kubectl -n vauban wait --for=condition=Ready pod/feeds --timeout=5m
kubectl -n vauban cp feeds/. feeds:/feeds
kubectl -n vauban delete pod feeds
kubectl -n vauban patch cronjob vauban-maintain -p '{"spec":{"suspend":false}}'
```

Vauban counts the age of the advisories from the newest one in your bundle, and warns you past a day. You carry a
bundle in once a week? Set `maintain.advisories.staleAfterHours` to 192, eight days, and as much for
`maximum_age_hours` if your policy has that rule
([Advisory feeds](#advisory-feeds)).

**What doesn't work there:** a remote repository over a registry you can't reach, which still serves what it
already holds; an identity provider outside; signing by identity through the public Sigstore, so sign with a key
that [your repositories trust](https://monge.build/vauban/docs/reference/signatures#trust); and the check of a new password against known
leaks, unless `serve.breachedPasswordsUrl` names a copy you host.

## Advisory feeds

`maintain.advisories.feeds` names the feeds each run brings up to date. Vauban compares what artefacts
hold with five of them today: `Debian`, `Alpine`, `npm`, `Maven` and `crates.io`. Any other is imported,
which takes time and room, and compared with nothing: leave it out. With
`maintain.advisories.source`, a run first downloads all of them, whole, into scratch space of
`maintain.advisories.downloadSize`. The default, `2Gi`, does not hold every distribution at once: a
pod that needs more is evicted, and the run fails. Measured on 24 December 2026, on 4 CPUs, into an
empty database:

| Feed | Download | Records | First import |
| --- | --- | --- | --- |
| Chainguard | 1.4 GB | 1,637,000 | 15 min |
| Ubuntu | 1.0 GB | 82,000 | 14 min |
| Wolfi | 340 MB | 403,000 | 5 min |
| npm | 226 MB | | not measured |
| Debian | 95 MB | 82,000 | 90 s |
| Red Hat | 32 MB | 27,000 | 90 s |
| Alpine, AlmaLinux, Rocky Linux | 7 to 10 MB each | 5,000 to 12,000 | under 1 min each |
| crates.io | 4 MB | 3,400 | under 1 min |
| The eight distributions together | 2.8 GB | 2,256,000 | 38 min |
| Debian, Alpine, npm and Maven together | 340 MB | 337,000 | 4 to 7 min |

Add up the feeds you name and leave half as much again, since they grow: `5Gi` for the eight. They
take 7 GB in PostgreSQL, and Debian, Alpine, npm and Maven 0.8 GB. A later run reads every feed again and
keeps what changed: 11 min for the eight when nothing did.

How old the advisories are is what the Overview, the `VaubanAdvisoryFeedStale` alert and a policy's
`advisory_data_staleness` rule go by. A feed `maintain` downloads is as old as its last download that
succeeded. A feed read from the bundle on `maintain.advisories.mirrorClaim` is as old as the newest
advisory in the whole bundle: some feeds go months without a new one, so none is dated apart.

To renew a bundle, download every feed `maintain.advisories.feeds` names, and replace them all
together: a feed left behind takes the date of the others, and nothing tells it apart.

```sh
for feed in Debian Alpine npm Maven crates.io; do
  mkdir -p "advisories/$feed"
  curl --fail --output "advisories/$feed/all.zip" \
    "https://osv-vulnerabilities.storage.googleapis.com/$feed/all.zip"
done
```

The Overview and the alert speak up once the oldest feed is past
`maintain.advisories.staleAfterHours`, a day by default: set it, and the rule's `maximum_age_hours`,
past how often you renew, 192 for a bundle renewed each week. A bundle of feeds that all change
rarely needs more.

Take a feed off `maintain.advisories.feeds`, and from the next run on:

- it no longer counts in how old the advisories are;
- its packages count as not compared, as those of a feed whose first sync has not ended;
- what is known from it stays, and still counts in verdicts: an image refused for one of its
  advisories is refused until the advisory is waived. The findings say that its feed is no longer
  synced.

List it again, and it is synced and counts as before. With no feed on the list the advisories have no
age: the Overview says that no feed keeps them up to date, the alert has nothing to fire on, and an
`advisory_data_staleness` rule refuses. Take that rule out of the policy before emptying the list.

A run holds within the default `limits.memory`: 158 MiB at most, measured with the eight as OSV
publishes them. An `all.zip` you repack with a tool that writes each entry's size after it, as Go's
and Java's do, is read with its whole index in memory: about 350 MiB more for one as large as
Chainguard's.

While a first import outlasts `maintain.schedule`'s interval, no other run starts beside it, and
none is counted as failed; the next one starts once it ends. The alert on a `maintain` that has not
succeeded waits for three intervals. A run stopped before its end loses nothing: the next one reads
the feeds again and keeps what is missing.

## Upgrading

`helm upgrade` with the next chart version. The migrate hook runs before any pod is replaced, and
every migration is forward-only and leaves the schema usable by the release before it, so the
old pods keep serving until the rollout ends. `serve`'s pods are replaced one at a time, each old
one stopped only once its replacement is ready. A pod of `serve` or `web` told to stop goes on
answering for `stopDelaySeconds` (5 s), so the ingress or gateway stops sending to it first. Where
yours notices a stopped pod later, raise `stopDelaySeconds`, or a client may see a request fail
during a rollout. Pods of a chart that has no `stopDelaySeconds` yet stop at once: the upgrade that replaces
them may cut a few requests, so do it in a quiet moment.

[Back up first](https://monge.build/vauban/docs/operate/backup-and-restore). To go back to
the release before, use `helm rollback`, or install its chart again, as a revert in Git does: the schema
stays as it is. Each release's migrations keep the release just before it working, `maintain` included, and
none earlier: going back further means restoring.

Upgrade while no database backup is running. A migration that alters a table waits for the
transactions open on it, 2 s at a time so that pulls go on, and the hook gives up within Helm's
default five minutes. The migrate Job's log then names the migration: it changed nothing, so upgrade
again once the backup ends.

**On an install that never saved a policy, this release adds a rule to the default one,**
`known-components`. A repository that enforces policy then refuses a Helm chart, or any other OCI
artefact that is no image, until its components are known. An attachment held where its subject is not,
a cosign signature copied alone for instance, is an artefact of its own and is refused too. What
repositories hold is judged again once the upgrade ends.

To look first, save the policy as it stands before you upgrade, from Policies: a policy somebody saved
is left as it is. After the upgrade, add these lines to it there, and read the preview before saving:

```toml
[[rules]]
id = "known-components"
rule = { kind = "components_known" }
```

Once every pod runs this release, push an SBOM of each artefact the preview would refuse, as its referrer,
signed by a signer its repository trusts
([how, for a chart](https://monge.build/vauban/docs/use/oci/helm-charts#release)), or disable the rule
for its repository, `charts` here. Where a licence rule is in force no SBOM stands in, so disable it
there:

```toml
[[rules]]
id = "known-components"
disabled_for = ["charts"]
rule = { kind = "components_known" }
```

**With this release, the tags of remote OCI repositories follow their upstream.** Once
`registry.ociTagRefreshSeconds` (600 s) has passed since its last answer, a pull by tag asks the upstream
where the tag points before it is answered. If the tag moved, Vauban downloads the layers it doesn't hold,
and answers with the new image, however long that takes. Where policy is enforced, the new image is judged
as on a first pull. If the upstream doesn't answer within 5 s, limits requests or doesn't give the new image,
the image held is served, `serve` logs `the image held is served from the cache`, and the upstream is asked
again once the interval has passed. To keep one remote's tags where they are, add `immutable` to its line in
`registry.repositories` before you upgrade; to keep every remote's, set `registry.ociTagRefreshSeconds: 0`.
The image a tag moved from stays pullable by its digest until retention deletes it.

**On an install that reads its advisories from a bundle carried in,** the Overview, the
`VaubanAdvisoryFeedStale` alert and the `advisory_data_staleness` rule go by the newest advisory in that
bundle. Renew the bundle before upgrading, and set `maintain.advisories.staleAfterHours`, and the
rule's `maximum_age_hours` if your policy has one, past how often you renew it
([Advisory feeds](#advisory-feeds)): a repository that enforces the rule refuses every pull once the
advisories are older.

**Before emptying `maintain.advisories.feeds`,** take an `advisory_data_staleness` rule out of the policy: with
no feed on the list, the advisories have no age, and the rule refuses.

A large index is built while pushes go on; a long pull or a database backup under way delays it, and
the hook with it. If the hook is stopped during such a build, the next one may refuse to migrate over
the index left unfinished. Its log names it: as `vauban_migration`, clear it, then upgrade again. The
old pods keep serving meanwhile.

```sh
psql "$VAUBAN_MIGRATION_DATABASE_URL" -c 'DROP INDEX CONCURRENTLY vauban.manifest_reference_by_blob'
```

The install's administrator is a person. Before upgrading, have `bootstrapSecret` name one, who holds
a password or has signed in through the identity provider: a `serve` naming a service account there
stops at startup, saying so, while the old pods keep serving. A service account named there before
no longer administers the install nor sets its policy. If it is used for nothing else, revoke its
tokens: `GET /api/service-accounts/<name>/tokens` lists them, each live one offers its `revoke`
address, and a registry client using one is refused two seconds later at most.

A remote repository that covers a whole registry, declared with `keep-days`, `keep-last` or `quota`,
used to leave the images held below it out of them. They now apply, though nothing in the list
changed: the first `maintain` after the upgrade deletes what the two retention rules don't keep, and
a remote already past its quota refuses an image it doesn't hold until there is room. Nothing lists
beforehand what will be deleted: to decide later, take the rule out of the list before upgrading. What
is deleted is a copy, fetched again when it is next asked for as long as its upstream still has it.
Promote an image you can't fetch again first: what another repository holds of it is kept.

A path below such a remote that has a line of its own in the list, as `dockerhub/library/alpine=…`
below `dockerhub=…`, is a repository of its own from this release on, whether or not an image was held
there first: its line decides everything about it, with its entry in `registry.access` if it has one.
Before upgrading, look for such lines, and check that the two say all you mean for the path:

- `anonymous-read` on its line, and every right on it, on its line or in `registry.access` but not in
  both, as those on the remote don't count for it;
- `enforce` or `enforce=off`: a line that says neither takes `enforce` from the remote's in the same
  list, or else leaves enforcement as it was, and later changes to the remote's don't reach the
  path. The declare Job's log names each path that doesn't enforce policy below a remote that does,
  unless its line says `enforce=off`;
- its `keep-days`, `keep-last` and `quota`: a line without one sets no such limit, and what the path
  holds leaves the remote's quota.

Retiring the remote no longer retires the path.

The path goes on trusting whom the remote trusts to sign at the time of the upgrade. From then on
[its trust](https://monge.build/vauban/docs/reference/signatures#trust) is its own: a signer
or a key withdrawn from the remote is withdrawn from the path apart. After upgrading, grant again under
the path the waivers it needs, and name the path beside the remote in a rule's `disabled_for` where
that rule is to be left out for both. If you want none of this for a path, take its line out before
upgrading: a path the remote held an image under before the line was added stays below it. Taken out
later, the line retires the path, and nothing in this release puts it back below the remote: add the
line again to return it to service.

Who may do what on those repositories can be given in `registry.access` instead of on each line:
`registry.access.repositories.<name>` lists the principals for each of `read`, `write`, `promote`,
`waive` and `set-policy`, and `registry.access.groups.<name>` declares a group of people once, named
`@<name>` there or on a line. A repository given rights on its line is given none there. An image
that predates groups refuses an access file declaring one, and applies nothing; one applying a line
that names `@<name>` takes it for a name nobody holds, and takes back what the group gave on that
repository. The Job reads it as a file, from the ConfigMap `vauban-access`, and refuses the whole
declaration, applying nothing, when the two do not match. Rights moved from the lines into
`registry.access` are taken back by an older chart's Job or an older image applying the list, which
reads the lines alone: roll back by putting them back on the lines first, or roll forward.

`registry.access.install` names who administers the install, under `administer`, and who sets its
policy, under `set-policy`: people, or `@<name>` for a group of them. A service account named there,
directly or in a group, kept or listed in `service-accounts`, refuses the whole declaration, applying
nothing. A name no person with an active account holds is skipped and said in the Job's log, with
the group it came through: once their account is active, run the Job again, with `helm upgrade` or a
sync of the whole application in Argo CD. A right the file no longer gives, or gave to an account
since ended, is taken back; the Job's log names each right given or taken back, and each is audited.
A list naming no repository applies nothing, `install` included. The operator's two rights are
never taken back, nor any held on the install before this release. An image that predates `install`
refuses an access file naming it, and applies nothing; the rights it gave stay held under an older
image, so take them out of the file and apply it before rolling back.

`registry.access.service-accounts.<name>: {}` makes a service account, before the rights it is given.
Taken off the list, an account goes out of use and its tokens are refused for good: listed again, it
needs new ones. The Job's log names each. Without the key, every account is left as it is; an account
created by hand belongs to the list once you list it. An image that predates the key refuses the file
and applies nothing: take the key out before rolling back, which leaves the accounts in use. One that
predates `token` refuses the file too: take the `token` lines out before rolling back, and the tokens
they declared are accepted for a day.

A change of `registry.repositories` or `registry.access` alone restarts no pod. The list is kept in
the ConfigMap `vauban-repositories` and the access in `vauban-access`, and the declare hook Job
reads them there: `helm upgrade` runs the Job every time, and Argo CD sees either ConfigMap change,
starts a sync if the application syncs by itself, and runs the Job once the new list is in place.
Sync the whole application: Argo CD runs no hook when only some of its resources are synced. If the
Job fails, the ConfigMaps already match Git, so correct the list, or sync again once the cause is
gone.

When the declaration is refused, `helm upgrade` says only `job vauban-declare failed:
BackoffLimitExceeded`. `kubectl -n vauban logs job/vauban-declare` gives the reason. Nothing of it was
applied, unless the log says that only a service account's token was not taken.

## Moving from an Ingress to a Gateway

The chart routes through one of the two at a time, so a Gateway and a route of your own answer beside the
Ingress while you switch. For a release named `vauban`, on Envoy Gateway and with cert-manager:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: vauban-gateway, namespace: vauban }
spec:
  # Not the Ingress's Secret: a second Certificate written there is never ready.
  secretName: vauban-gateway-tls
  dnsNames: [vauban.example.com]
  issuerRef: { kind: ClusterIssuer, name: letsencrypt }
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: { name: edge, namespace: vauban }
spec:
  gatewayClassName: eg
  listeners:
    - name: https
      protocol: HTTPS
      port: 443
      hostname: vauban.example.com
      tls: { certificateRefs: [{ name: vauban-gateway-tls }] }
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: vauban-switch, namespace: vauban }
spec:
  parentRefs: [{ name: edge }]
  hostnames: [vauban.example.com]
  rules:
    # serve.pathPrefixes
    - matches:
        - path: { type: PathPrefix, value: /api }
        - path: { type: PathPrefix, value: /v2 }
        - path: { type: PathPrefix, value: /npm }
        - path: { type: PathPrefix, value: /maven }
        - path: { type: PathPrefix, value: /cargo }
      timeouts: { request: 0s }
      backendRefs: [{ name: vauban-serve, port: 80 }]
    - backendRefs: [{ name: vauban-web, port: 80 }]
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: ClientTrafficPolicy
metadata: { name: edge, namespace: vauban }
spec:
  targetRefs: [{ group: gateway.networking.k8s.io, kind: Gateway, name: edge }]
  tls: { minVersion: "1.3" }
  headers:
    lateResponseHeaders:
      # Add "; includeSubDomains" if your Ingress sent it, as ingress-nginx does by default.
      set: [{ name: Strict-Transport-Security, value: max-age=31536000 }]
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: BackendTrafficPolicy
metadata: { name: vauban, namespace: vauban }
spec:
  # This route, and the chart's own from step 3.
  targetRefs:
    - { group: gateway.networking.k8s.io, kind: HTTPRoute, name: vauban-switch }
    - { group: gateway.networking.k8s.io, kind: HTTPRoute, name: vauban }
  timeout: { http: { connectionIdleTimeout: 60s } }
```

1. Apply it with your own host, issuer and GatewayClass. Once the Certificate and the Gateway are ready,
   check the host through the Gateway's address while everyone still goes through the Ingress. An issuer
   that answers HTTP-01 through the Ingress controller needs port 80 of the host to keep reaching that
   controller, at every renewal too: else give it a Gateway API solver, or DNS-01.
2. Send the host's traffic to the Gateway: change its DNS record, the load balancer's backend or the
   CDN's origin. Both ways in answer meanwhile, so a slow DNS change breaks nothing. While the Ingress
   controller holds the nodes' ports 80 and 443, the Gateway needs an address or a port of its own.
3. Upgrade with `ingress.enabled: false`, `gateway.enabled: true`, the same `gateway.host`, and
   `gateway.parentRef.name: edge`. Delete the `vauban-switch` route once you are sure to stay.

To return before step 3, send the traffic back. After it, while `vauban-switch` is there, upgrade with
the Ingress's values, then send the traffic back.

Where Git declares the install, declare these objects there too: nothing else would put them back. If the
proxies in `serve.trustedProxies` change with the edge, name both the old and the new while you switch.

## Pulling Vauban through Vauban

An install can serve its own images, judged by its own policy. Declare a remote repository over
the registry that publishes them, then point `image.registry` at it:

```yaml
registry:
  repositories:
    - "vauban-images=ghcr.io/mongecorp;read=cluster"
  access:
    service-accounts:
      cluster:
        token:
          secret: vauban-pull
  # If that registry asks you to sign in: the Secret the install pulls with, which the remote signs in with too.
  upstreamCredentialsSecret:
    name: ghcr-pull
    key: .dockerconfigjson
image:
  registry: vauban.example/vauban-images
imagePullSecrets:
  - name: vauban-pull
  - name: ghcr-pull
```

The kubelet signs in as a service account granted `read` there, `cluster` here, which the same
upgrade makes. It takes its token from the Secret the kubelet pulls with: make it before the upgrade,
as [Tokens from a Secret](#tokens-from-a-secret) shows. `upstreamCredentialsSecret` serves every remote: if
others sign in too, name a Secret that holds all their registries.

A node pulls an image only when it does not hold it yet, and while no `serve` pod is ready nothing
answers that pull, Vauban's own included. Install from `ghcr.io/mongecorp` first and switch once
`serve` is ready. An upgrade pulls through the pods it is about to replace, which keep serving
until their replacements are ready. If `serve` is down on every node, point the chart back with
`helm upgrade --reuse-values --set image.registry=ghcr.io/mongecorp`: `ghcr-pull`, kept beside
`vauban-pull`, is what lets the nodes pull from there again.

If Vauban refuses an image it needs itself, turn enforcement off on the **vauban-images** page: that
takes effect at the next pull and needs no new pod. An upgrade whose new pods are refused leaves the
old ones running, so that is enough; only when no `serve` answers, point the chart back as above.
The denial the refused pull names says what to correct before turning enforcement on again.

### Requiring their signature and provenance

The `ci` workflow of Vauban's repository signs every image it publishes and attests its SLSA provenance.
These steps have `vauban-images` serve no other. Trust and rules come first and enforcement last, so
that nothing the install runs on is refused on the way.

1. Let the operator say whom the repository trusts. Leave `enforce` out of the declaration, so that
   enforcement stays a switch on the repository's page:

   ```yaml
   registry:
     repositories:
       - "vauban-images=ghcr.io/mongecorp;read=cluster;read=operator;set-policy=operator"
   ```

2. [Sign in to the API](https://monge.build/vauban/docs/reference/api#sign-in). The steps below use its `session`
   file and `$VAUBAN`.

3. Trust the workflow for every release, and by name, after `--args`, what that leaves out: `main`
   if the install follows the charts published from it, and the tag of each pre-release it runs. Keep
   those that apply:

   ```sh
   jq -n '
     "https://github.com/mongecorp/vauban/.github/workflows/ci.yml" as $workflow
     | "https://token.actions.githubusercontent.com" as $issuer
     | {signers: ([{$workflow, $issuer}]
         + ($ARGS.positional | map({identity: "\($workflow)@\(.)", $issuer})))}' \
     --args refs/heads/main refs/tags/v1.4.0-rc.1 > trust.json
   curl --fail-with-body --cookie session -o trusted.json -w '%header{etag}' \
     "$VAUBAN/api/repository-trust/vauban-images" > etag
   curl --fail-with-body --cookie session -X PUT -H "Origin: $VAUBAN" \
     -H "If-Match: $(cat etag)" \
     --json @trust.json "$VAUBAN/api/repository-trust/vauban-images"
   ```

   Do it again before upgrading to another pre-release, naming both: a declaration replaces the one
   before, and the pods still running the old one may have to pull it.

4. Write both rules, leaving out every other repository. The provenance rule names the builder and no
   `source`, which is another at each release:

   ```sh
   OTHERS=$(curl --fail-with-body --cookie session "$VAUBAN/api/repositories" \
     | jq -c '[.repositories[].name | select(. != "vauban-images")]')
   cat > rules.toml <<RULES

   [[rules]]
   id = "vauban-signed"
   author = "operator"
   modified_at = "2026-12-01T00:00:00Z"
   disabled_for = $OTHERS
   rule = { kind = "signature_required" }

   [[rules]]
   id = "vauban-built-by-github"
   author = "operator"
   modified_at = "2026-12-01T00:00:00Z"
   disabled_for = $OTHERS
   rule = { kind = "provenance_required", builder = "https://github.com/actions/runner/github-hosted" }
   RULES
   ```

   The API lists only the repositories you may read: add to both `disabled_for` any other that
   `registry.repositories` declares, by the name before its first `=` or `;`.

5. Ask what these two alone would refuse, which puts nothing in force. It counts what every
   repository holds; a preview names the repositories its reader may read, and counts the others in
   `refusedElsewhere`:

   ```sh
   PREVIEW=$(curl --fail-with-body --cookie session -H "Origin: $VAUBAN" \
     -H 'Content-Type: text/plain' --data-binary @rules.toml "$VAUBAN/api/policy-previews" \
     | jq -r .links.self.href)
   until curl --fail-with-body --cookie session "$VAUBAN$PREVIEW" > preview.json \
     && jq -e '.isComplete or .isStalled or .isSuperseded' preview.json; do sleep 2; done
   jq '{isComplete, refusedByRepository}' preview.json
   ```

   A preview left incomplete counted only a part: see that `work` is running, and ask again. If it
   names another repository than `vauban-images`, add that one to both `disabled_for` in `rules.toml`
   and ask again. Then put them in force beside the rules there are:

   ```sh
   curl --fail-with-body --cookie session -o policy.json -w '%header{etag}' "$VAUBAN/api/policy" > etag
   (jq -r .text policy.json; cat rules.toml) > policy.toml
   curl --fail-with-body --cookie session -X PUT -H "Origin: $VAUBAN" -H 'Content-Type: text/plain' \
     -H "If-Match: $(cat etag)" \
     --data-binary @policy.toml "$VAUBAN/api/policy"
   rm session etag
   ```

   A repository declared later inherits both rules until it is added to them too.

6. Open the **vauban-images** page: it says how many of the images held there enforcement would
   refuse, and by which rule. The artefacts list, narrowed to that repository and to non-compliant,
   names them. An image of a multi-arch index counts once it was pulled for its own platform, and each
   image is counted under the first rule that refuses it. Once none the install runs is among them,
   turn enforcement on.

## Tokens from a Secret

A service account listed in `registry.access.service-accounts` can take its token from a
`kubernetes.io/dockerconfigjson` Secret of the install's namespace, the one a cluster pulls with:

```yaml
registry:
  repositories:
    - releases
  access:
    service-accounts:
      cluster:
        token:
          secret: vauban-pull
      ci:
        token:
          secret: vauban-ci
    repositories:
      releases:
        read: [cluster, ci]
        write: [ci]
```

**1. Make the Secret,** before the upgrade that names it. Its user name is the account's, and its
password a token of your own making, 32 random bytes in URL-safe base64 as this command makes them.
A password a vault generates by itself is usually refused, even at 43 characters: make it with this
command, and keep it in the vault:

```sh
TOKEN=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
kubectl -n vauban create secret docker-registry vauban-pull \
  --docker-server=vauban.example --docker-username=cluster --docker-password="$TOKEN"
```

Or make the token with the same command, keep it in your vault, and have an external secret store write
the Secret from it:

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: vauban-pull
  namespace: vauban
spec:
  secretStoreRef:
    kind: ClusterSecretStore
    name: vault
  data:
    - secretKey: token
      remoteRef:
        key: vauban/cluster
        property: token
  target:
    template:
      type: kubernetes.io/dockerconfigjson
      data:
        .dockerconfigjson: |
          {"auths": {"vauban.example": {"username": "cluster", "password": "{{ .token }}"}}}
```

The Job does not wait for the store: check that the Secret is there first
(`kubectl -n vauban get secret vauban-pull`).

**2. Upgrade.** The declare Job reads the Secret, keeps the token's hash, and says in its log when the
token ends, a year after it was first received. `serve`, `work` and `maintain` never see the Secret, nor
does the ConfigMap hold anything of it.

**3. Give the same Secret to the namespaces that pull,** and name it in their `imagePullSecrets`. Whoever
may read it there may do what the account may. So may whoever can write it in Vauban's own namespace,
as the next upgrade takes the token it then holds.

A pipeline signs in with its own account's token, from wherever it keeps its secrets, the vault above
for one:

```sh
printf %s "$VAUBAN_TOKEN" | docker login vauban.example --username ci --password-stdin
docker push vauban.example/releases/app:1.0
```

**To replace a token,** change the Secret in the install's namespace, then upgrade or sync: the Job alone
reads it, so a change of the Secret by itself changes nothing, and a vault that rotates its secrets
needs an upgrade or a sync after each rotation. The former token is accepted for 24 hours more: change
the Secret in the other namespaces within that time. The Job's log says until when.

**A token somebody else may know is revoked, not replaced.** Revoke it in Settings, under the service
account, which ends it at once; then change the Secret and upgrade.

**When the Job fails over a Secret,** its log names the Secret and says why. The rest of the declaration is
applied, and the account's tokens are left as they are. Mend the Secret, then upgrade or sync again.

## Watching it in Grafana

`serve` and `work` expose Prometheus metrics at `/metrics` on their own port. The chart routes neither path to
the outside. Each release has a Grafana dashboard of what they say, apart from the chart: whether the API servers,
the workers, the web interface, PostgreSQL and S3 answer, requests, failures and latency by protocol, the
repositories most read and written, what policy stops, what `work` has left to deliver, the read cache and the
pods. How PostgreSQL and S3 hold up is in two folded rows.

```yaml
monitoring:
  podMonitor:
    enabled: true
    tokenSecret:
      name: vauban-metrics
```

```sh
curl -fsSO https://raw.githubusercontent.com/mongecorp/vauban/v<version>/observability/grafana-dashboard.json
```

Import that file in Grafana, or let the sidecar of Grafana's chart load it from a ConfigMap, in a namespace the
sidecar watches:

```sh
kubectl create configmap vauban-dashboard --from-file=grafana-dashboard.json
kubectl label configmap vauban-dashboard grafana_dashboard=1
```

Its advisories turn red after a day: change that panel's threshold if you change
`maintain.advisories.staleAfterHours`.

`podMonitor` needs the Prometheus Operator's CRDs. Without them, scrape `serve` and `work` under one `job`, with
`namespace`, `pod` and `container` as labels, and the web pods, whose `/metrics` is empty, under that job's name
followed by `-web`. The panels of the pods read the kubelet's own metrics. How many API servers and workers there
should be is kube-state-metrics' to say: without it, a pod that never started is not missed.

The folded rows on PostgreSQL and S3 go further when their own metrics are scraped too, and leave those panels
empty otherwise: postgres_exporter's, with `--collector.stat_statements` for the slowest statements, and the
store's, which tell what it transfers and the room it has left. They read MinIO's and Garage's.

**The repositories' names** are only told to a scrape that may know them. Without a token, `/metrics` answers
everything else and names none. With one, it names the repositories its holder may read, and counts each from the
first scrape that names it. Create a service account under Settings, Service accounts, give it `read` on the
repositories to follow, issue it a token, and keep that in the Secret `tokenSecret` names:

```sh
kubectl -n vauban create secret generic vauban-metrics --from-literal=token=…
```

That token can also pull from those repositories: keep it as you would any other. When it expires or is revoked,
the scrape goes on, and the names stop.

## Autoscaling

**Turn it on, for `serve` and for `work`.** With a fixed number of pods, a burst of downloads fills the memory of
the `serve` you have, and a burst of pushes leaves images waiting for `work` to read and judge them. It's off by
default only because it needs KEDA, which your cluster may not run yet.

| | Adds a pod when | From, to |
| --- | --- | --- |
| `serve` | its pods use more than half of their memory limit, on average | 2 to 3 |
| | more than one transfer per pod waits for memory | |
| | each pod has more than 512 requests to answer, half of what it handles at once | |
| | each pod sends more than 100 MB/s | |
| `work` | more than 100 events per pod wait in the outbox | 2 to 4 |
| | the oldest event has waited more than 5 minutes | |

Half of the limit is what keeps room for a burst: as much memory is free as is used, so one pod's worth of two, and
two of four. A new pod takes about a minute to help, and that room is what serves the requests until then. A transfer
waits 30 seconds at most, so the pod a wait adds serves those that follow, not the one that waited. At `maxReplicas`
nothing more is added: raise it if `serve` stays there.

**1. Install KEDA.** [KEDA](https://keda.sh) asks Prometheus how much there is to do, and sets the number of pods
by it. You need both, and Prometheus must scrape Vauban and the kubelets.

```sh
helm upgrade --install keda keda --repo https://kedacore.github.io/charts --version 2.21.2 \
  --namespace keda --create-namespace
```

A cluster has one server of external metrics. Where prometheus-adapter serves them already, take its `external` rules
out before you install KEDA; its other rules may stay.

**2. Make room in PostgreSQL.** Each `serve` may open 31 connections and each `work` 8, and the chart counts them
twice, as a stopping `serve` keeps its own until its downloads end. Set `max_connections` in PostgreSQL first, then
`database.maxConnections` here:

| Most `serve` | Most `work` | Connections |
| --- | --- | --- |
| 3 | 4 | 285 |
| 4 | 4 | 347 |
| 6 | 8 | 535 |

**3. Turn it on.** `examples/autoscaling.yaml` goes over your own values. Name your Prometheus in it first:

```sh
helm upgrade --install vauban oci://ghcr.io/mongecorp/charts/vauban --version <version> \
  --namespace vauban --values values.yaml --values vauban/examples/autoscaling.yaml
```

**4. Check it.** Both are `READY` and every target shows a value a minute or two later. Where one doesn't, its
events say what Prometheus didn't answer: nothing scales on that value, and while one is missing no pod is taken away
either.

```sh
kubectl -n vauban get scaledobject,hpa
kubectl -n vauban describe scaledobject vauban-serve
```

KEDA creates and owns the two `HorizontalPodAutoscaler`: change the values here, never them, and add none of your own
for `serve` or `work`.

`serve` goes back down one pod every ten minutes, once five have passed with less to do. The pod that stops takes no
new request and has `serve.terminationGracePeriodSeconds`, 30 minutes, to finish its downloads. A `work` that stops
hands what it was doing to another at once.

The target follows `serve.resources.limits.memory`. Keep more or less of it free with
`serve.autoscaling.memoryPerReplica`, and count what `registry.cacheMemorySize` holds for good: a cache of
half the limit would keep `serve` at its most.

## Confining the network

On a cluster that enforces network policies, `networkPolicy.enabled` ships one for Vauban. Off, each
operator works out alone what every pod has to reach.

With it on, ingress is confined: only the peers `networkPolicy.edge` names reach `serve` and the web
interface on 8080, and only the peers `networkPolicy.scraper` names reach `serve`'s and `work`'s
`/metrics`. `work` and the `maintain`, `migrate` and `declare` jobs take no other ingress. Name your
gateway or ingress controller in `edge`, and your monitoring in `scraper`, as NetworkPolicy peers; an
empty `edge` lets any pod in the cluster reach the edge.

Egress always allows cluster DNS (name it in `networkPolicy.dns`). What each pod reaches beyond it:

- `serve` reaches the database, the store, the collector, and the registries its remote repositories
  proxy, with their sign-in and download hosts (for Docker Hub: `registry-1.docker.io`,
  `auth.docker.io`, `production.cloudfront.docker.com`); an install that signs people in through a
  provider or checks passwords against a public list reaches those hosts too.
- `maintain` reaches the database, the store, the collector, and the source of its advisory feeds.
- `work`, `migrate`, `declare` reach the database, the store and the collector.
- the web interface reaches nothing.

These destinations are named by hostname, which a NetworkPolicy cannot match, so egress is allowed to
every destination unless `networkPolicy.egress` confines it. Each entry there is a NetworkPolicy egress
rule, with `to` (the peers) and optional `ports` — set them where your CNI resolves egress by address,
or use your CNI's own hostname policy beside this one. Cluster DNS stays allowed either way.

## Configuring

Every value is described where it is set, in `values.yaml` (`helm show values
oci://ghcr.io/mongecorp/charts/vauban`). Beside it, `examples/` holds a first install, autoscaling, a policy
showing every kind of rule, and a declaration of whom a repository trusts. The rest is in the documentation:

| To read about | Go to |
| --- | --- |
| what each setting does | [Settings](https://monge.build/vauban/docs/reference/environment) |
| the lines of `registry.repositories`, and who may do what | [Repositories](https://monge.build/vauban/docs/administer/repositories), [Rights](https://monge.build/vauban/docs/administer/rights) |
| what the edge in front must provide, with Envoy Gateway and with an Ingress | [HTTPS and routing](https://monge.build/vauban/docs/operate/https-and-routing) |
| where Vauban connects, a proxy, a company's certificate authority | [Outbound connections](https://monge.build/vauban/docs/operate/outbound-connections) |
| how much disk PostgreSQL needs | [Database](https://monge.build/vauban/docs/operate/database#plan-the-room) |
| the alerts, and what to do when one fires | [Alerts](https://monge.build/vauban/docs/operate/alerts) |
| backing up and restoring | [Backup and restore](https://monge.build/vauban/docs/operate/backup-and-restore) |
