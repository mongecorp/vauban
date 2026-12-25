import { APIRequestContext, expect, request as requests } from '@playwright/test';
import { createHash, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const OCI_MANIFEST = 'application/vnd.oci.image.manifest.v1+json';
const CYCLONEDX = 'application/vnd.cyclonedx+json';
const OCI_INDEX = 'application/vnd.oci.image.index.v1+json';

/** Where serve answers the registry API: tests/e2e/run.sh's serve, which the dev server does not proxy. */
const REGISTRY = process.env['VAUBAN_REGISTRY_URL'] ?? 'http://127.0.0.1:8080';

/** What a browser sends with a request from the SPA's own origin, which the API asks of a write. */
const SAME_ORIGIN = { 'sec-fetch-site': 'same-origin' };

/** A Debian 12 package, as a pushed image's dpkg database lists it. */
export interface DebianPackage {
  readonly name: string;
  readonly version: string;
}

function digestOf(content: Buffer): string {
  return `sha256:${createHash('sha256').update(content).digest('hex')}`;
}

/** One ustar entry: its 512-byte header, then its content padded to a whole block. */
function tarEntry(path: string, content: Buffer): Buffer {
  const header = Buffer.alloc(512);
  const field = (text: string, offset: number, length: number) =>
    header.write(text.padEnd(length, '\0').slice(0, length), offset, 'ascii');
  field(path, 0, 100);
  field('0000644', 100, 8);
  field('0000000', 108, 8);
  field('0000000', 116, 8);
  field(content.length.toString(8).padStart(11, '0'), 124, 12);
  field('00000000000', 136, 12);
  field('        ', 148, 8);
  field('0', 156, 1);
  field('ustar\x0000', 257, 8);
  const checksum = header.reduce((sum, byte) => sum + byte, 0);
  field(`${checksum.toString(8).padStart(6, '0')}\0 `, 148, 8);
  const padding = Buffer.alloc((512 - (content.length % 512)) % 512);
  return Buffer.concat([header, content, padding]);
}

/** A distribution that keeps its packages in a dpkg database, as its os-release names it. */
export interface DpkgDistribution {
  readonly id: string;
  readonly versionId: string;
}

const DEBIAN_12: DpkgDistribution = { id: 'debian', versionId: '12' };

/** A layer of `distribution` whose dpkg database holds `packages`, marked with `tag` so each is new. */
function debianLayer(
  tag: string,
  packages: readonly DebianPackage[],
  distribution: DpkgDistribution = DEBIAN_12,
): Buffer {
  const status = packages
    .map((p) => `Package: ${p.name}\nStatus: install ok installed\nVersion: ${p.version}\n`)
    .join('\n');
  return Buffer.concat([
    tarEntry(
      'etc/os-release',
      Buffer.from(`ID=${distribution.id}\nVERSION_ID="${distribution.versionId}"\n`),
    ),
    tarEntry('etc/vauban-journeys', Buffer.from(tag)),
    tarEntry('var/lib/dpkg/status', Buffer.from(status)),
    Buffer.alloc(1024),
  ]);
}

/** A layer no package database is found in, marked with `tag` so each is new. */
function layerWithoutPackageDatabase(tag: string): Buffer {
  return Buffer.concat([tarEntry('etc/vauban-journeys', Buffer.from(tag)), Buffer.alloc(1024)]);
}

/** A bearer token for `repository`, exchanged for a Vauban token the signed-in principal mints. */
async function bearerFor(
  app: APIRequestContext,
  registry: APIRequestContext,
  principal: string,
  repository: string,
): Promise<string> {
  const minted = await app.post('/api/tokens', {
    headers: SAME_ORIGIN,
    data: { name: `journeys-${randomUUID()}`, expiresInDays: 1 },
  });
  expect(minted.status(), await minted.text()).toBe(201);
  const { secret } = (await minted.json()) as { secret: string };
  const basic = Buffer.from(`${principal}:${secret}`).toString('base64');
  const issued = await registry.get(
    `/v2/token?scope=repository:${repository}:push,pull&service=vauban`,
    { headers: { authorization: `Basic ${basic}` } },
  );
  expect(issued.status(), await issued.text()).toBe(200);
  return ((await issued.json()) as { token: string }).token;
}

async function pushedBlob(
  request: APIRequestContext,
  bearer: string,
  repository: string,
  content: Buffer,
): Promise<string> {
  const digest = digestOf(content);
  const authorization = { authorization: `Bearer ${bearer}` };
  const started = await request.post(`/v2/${repository}/blobs/uploads/`, {
    headers: authorization,
  });
  expect(started.status(), await started.text()).toBe(202);
  const location = new URL(started.headers()['location'] ?? '', 'http://registry');
  location.searchParams.set('digest', digest);
  const finished = await request.put(`${location.pathname}${location.search}`, {
    headers: { ...authorization, 'content-type': 'application/octet-stream' },
    data: content,
  });
  expect(finished.status(), await finished.text()).toBe(201);
  return digest;
}

/**
 * Pushes, as the principal `app` is signed in as, a Debian 12 image (or one of `distribution`)
 * holding `packages` to `repository` under `tag`, through the registry's own API; answers its
 * manifest digest.
 */
export async function pushedImage(
  app: APIRequestContext,
  principal: string,
  repository: string,
  tag: string,
  packages: readonly DebianPackage[],
  distribution?: DpkgDistribution,
): Promise<string> {
  return pushedLayer(app, principal, repository, tag, debianLayer(tag, packages, distribution));
}

/**
 * Pushes, as `pushedImage` does, an image whose composition cannot be determined: its one layer
 * holds no package database, so policy can never judge it.
 */
export async function pushedImageOfUnknownComposition(
  app: APIRequestContext,
  principal: string,
  repository: string,
  tag: string,
): Promise<string> {
  return pushedLayer(app, principal, repository, tag, layerWithoutPackageDatabase(tag));
}

async function pushedLayer(
  app: APIRequestContext,
  principal: string,
  repository: string,
  tag: string,
  layer: Buffer,
): Promise<string> {
  const request = await requests.newContext({ baseURL: REGISTRY });
  const bearer = await bearerFor(app, request, principal, repository);
  const manifest = await pushedManifest(request, bearer, repository, tag, layer, 'amd64');
  await request.dispose();
  return digestOf(manifest);
}

/** Pushes an image of `layer` for `architecture` under `reference`; answers its manifest. */
async function pushedManifest(
  request: APIRequestContext,
  bearer: string,
  repository: string,
  reference: string,
  layer: Buffer,
  architecture: string,
): Promise<Buffer> {
  const config = Buffer.from(
    JSON.stringify({
      architecture,
      os: 'linux',
      rootfs: { type: 'layers', diff_ids: [digestOf(layer)] },
    }),
  );
  const [layerDigest, configDigest] = [
    await pushedBlob(request, bearer, repository, layer),
    await pushedBlob(request, bearer, repository, config),
  ];
  const manifest = Buffer.from(
    JSON.stringify({
      schemaVersion: 2,
      mediaType: OCI_MANIFEST,
      config: {
        mediaType: 'application/vnd.oci.image.config.v1+json',
        digest: configDigest,
        size: config.length,
      },
      layers: [
        {
          mediaType: 'application/vnd.oci.image.layer.v1.tar',
          digest: layerDigest,
          size: layer.length,
        },
      ],
    }),
  );
  const put = await request.put(`/v2/${repository}/manifests/${reference}`, {
    headers: { authorization: `Bearer ${bearer}`, 'content-type': OCI_MANIFEST },
    data: manifest,
  });
  expect(put.status(), await put.text()).toBe(201);
  return manifest;
}

/**
 * Pushes to `repository`, as the principal `app` is signed in as, a CycloneDX SBOM claiming the
 * components of `purls`, as a referrer of the image `subject`; answers the SBOM manifest's digest.
 */
export async function pushedSbomAbout(
  app: APIRequestContext,
  principal: string,
  repository: string,
  subject: string,
  purls: readonly string[],
): Promise<string> {
  const document = Buffer.from(
    JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      components: purls.map((purl) => ({ type: 'library', name: purl, purl })),
    }),
  );
  return pushedReferrer(app, principal, repository, subject, CYCLONEDX, document);
}

/**
 * Pushes, as `pushedSbomAbout` does, a document stating `artifactType` as a referrer of the image
 * `subject`: one policy judges on its own; answers its manifest's digest.
 */
export async function pushedReferrerAbout(
  app: APIRequestContext,
  principal: string,
  repository: string,
  subject: string,
  artifactType: string,
): Promise<string> {
  const document = Buffer.from(`Notes on ${subject}`);
  return pushedReferrer(app, principal, repository, subject, artifactType, document);
}

async function pushedReferrer(
  app: APIRequestContext,
  principal: string,
  repository: string,
  subject: string,
  artifactType: string,
  document: Buffer,
): Promise<string> {
  const request = await requests.newContext({ baseURL: REGISTRY });
  const bearer = await bearerFor(app, request, principal, repository);
  const empty = Buffer.from('{}');
  const [documentDigest, emptyDigest] = [
    await pushedBlob(request, bearer, repository, document),
    await pushedBlob(request, bearer, repository, empty),
  ];
  const manifest = Buffer.from(
    JSON.stringify({
      schemaVersion: 2,
      mediaType: OCI_MANIFEST,
      artifactType,
      config: {
        mediaType: 'application/vnd.oci.empty.v1+json',
        digest: emptyDigest,
        size: empty.length,
      },
      layers: [{ mediaType: artifactType, digest: documentDigest, size: document.length }],
      subject: { mediaType: OCI_MANIFEST, digest: subject, size: 1 },
    }),
  );
  const digest = digestOf(manifest);
  const put = await request.put(`/v2/${repository}/manifests/${digest}`, {
    headers: { authorization: `Bearer ${bearer}`, 'content-type': OCI_MANIFEST },
    data: manifest,
  });
  expect(put.status(), await put.text()).toBe(201);
  await request.dispose();
  return digest;
}

/** Pushes a Helm chart to `repository`, as `helm push` stores it; answers its manifest's digest. */
export async function pushedChart(
  app: APIRequestContext,
  principal: string,
  repository: string,
  version: string,
): Promise<string> {
  const request = await requests.newContext({ baseURL: REGISTRY });
  const bearer = await bearerFor(app, request, principal, repository);
  const config = Buffer.from(JSON.stringify({ apiVersion: 'v2', name: 'scenarios', version }));
  const chart = Buffer.from(`a chart ${version}`);
  const [configDigest, chartDigest] = [
    await pushedBlob(request, bearer, repository, config),
    await pushedBlob(request, bearer, repository, chart),
  ];
  const manifest = Buffer.from(
    JSON.stringify({
      schemaVersion: 2,
      mediaType: OCI_MANIFEST,
      config: {
        mediaType: 'application/vnd.cncf.helm.config.v1+json',
        digest: configDigest,
        size: config.length,
      },
      layers: [
        {
          mediaType: 'application/vnd.cncf.helm.chart.content.v1.tar+gzip',
          digest: chartDigest,
          size: chart.length,
        },
      ],
    }),
  );
  const put = await request.put(`/v2/${repository}/manifests/${version}`, {
    headers: { authorization: `Bearer ${bearer}`, 'content-type': OCI_MANIFEST },
    data: manifest,
  });
  expect(put.status(), await put.text()).toBe(201);
  await request.dispose();
  return digestOf(manifest);
}

/**
 * Pushes, as `pushedImage` does, a multi-arch image that lists `images`, each a digest already
 * pushed there by its platform's architecture; answers its digest.
 */
export async function pushedIndex(
  app: APIRequestContext,
  principal: string,
  repository: string,
  tag: string,
  images: Readonly<Record<string, string>>,
): Promise<string> {
  const request = await requests.newContext({ baseURL: REGISTRY });
  const bearer = await bearerFor(app, request, principal, repository);
  const index = Buffer.from(
    JSON.stringify({
      schemaVersion: 2,
      mediaType: OCI_INDEX,
      manifests: Object.entries(images).map(([architecture, digest]) => ({
        mediaType: OCI_MANIFEST,
        digest,
        size: 1,
        platform: { os: 'linux', architecture },
      })),
    }),
  );
  const put = await request.put(`/v2/${repository}/manifests/${tag}`, {
    headers: { authorization: `Bearer ${bearer}`, 'content-type': OCI_INDEX },
    data: index,
  });
  expect(put.status(), await put.text()).toBe(201);
  await request.dispose();
  return digestOf(index);
}

/** A multi-platform image: its index, and the image it lists for each architecture. */
export interface MultiPlatformImage {
  readonly index: string;
  readonly images: Readonly<Record<string, string>>;
}

/**
 * Pushes, as `pushedImage` does, a Debian 12 image for each of `architectures`, and the index
 * listing them under `tag`, as a multi-platform build pushes them.
 */
export async function pushedMultiPlatformImage(
  app: APIRequestContext,
  principal: string,
  repository: string,
  tag: string,
  architectures: readonly string[],
): Promise<MultiPlatformImage> {
  const request = await requests.newContext({ baseURL: REGISTRY });
  const bearer = await bearerFor(app, request, principal, repository);
  const listed = [];
  for (const architecture of architectures) {
    const layer = debianLayer(`${tag}-${architecture}`, []);
    const manifest = await pushedManifest(
      request,
      bearer,
      repository,
      `${tag}-${architecture}`,
      layer,
      architecture,
    );
    listed.push({ architecture, manifest });
  }
  const index = Buffer.from(
    JSON.stringify({
      schemaVersion: 2,
      mediaType: OCI_INDEX,
      manifests: listed.map(({ architecture, manifest }) => ({
        mediaType: OCI_MANIFEST,
        digest: digestOf(manifest),
        size: manifest.length,
        platform: { os: 'linux', architecture },
      })),
    }),
  );
  const put = await request.put(`/v2/${repository}/manifests/${tag}`, {
    headers: { authorization: `Bearer ${bearer}`, 'content-type': OCI_INDEX },
    data: index,
  });
  expect(put.status(), await put.text()).toBe(201);
  await request.dispose();
  return {
    index: digestOf(index),
    images: Object.fromEntries(
      listed.map(({ architecture, manifest }) => [architecture, digestOf(manifest)]),
    ),
  };
}

/**
 * A bearer token for `repository` that the principal `app` is signed in as mints, as a client
 * that is no browser presents it.
 */
export async function clientBearer(
  app: APIRequestContext,
  principal: string,
  repository: string,
): Promise<string> {
  const registry = await requests.newContext({ baseURL: REGISTRY });
  const bearer = await bearerFor(app, registry, principal, repository);
  await registry.dispose();
  return bearer;
}

/** What the registry answered a pull of a manifest: its status, and the body of a refusal. */
export interface Pulled {
  readonly status: number;
  readonly refusal?: { readonly errors: { readonly detail: { readonly address: string } }[] };
}

/** Pulls, as the principal `app` is signed in as, the manifest `reference` from `repository`. */
export async function pulledManifest(
  app: APIRequestContext,
  principal: string,
  repository: string,
  reference: string,
): Promise<Pulled> {
  const request = await requests.newContext({ baseURL: REGISTRY });
  const bearer = await bearerFor(app, request, principal, repository);
  const pulled = await request.get(`/v2/${repository}/manifests/${reference}`, {
    headers: { authorization: `Bearer ${bearer}`, accept: OCI_MANIFEST },
  });
  if (pulled.status() === 403) {
    return { status: 403, refusal: (await pulled.json()) as Pulled['refusal'] };
  }
  return { status: pulled.status() };
}

/** Deletes, as the principal `app` is signed in as, the manifest `digest` from `repository`. */
export async function deletedManifest(
  app: APIRequestContext,
  principal: string,
  repository: string,
  digest: string,
): Promise<void> {
  const request = await requests.newContext({ baseURL: REGISTRY });
  const bearer = await bearerFor(app, request, principal, repository);
  const deleted = await request.delete(`/v2/${repository}/manifests/${digest}`, {
    headers: { authorization: `Bearer ${bearer}` },
  });
  expect(deleted.status(), await deleted.text()).toBe(202);
}

/** The signed images tests/scenarios/signatures/make.sh writes, which the scenarios' serve trusts. */
const SIGNED = join(__dirname, '../../../tests/scenarios/signatures');
const SIGSTORE_BUNDLE = 'application/vnd.dev.sigstore.bundle.v0.3+json';

/** A signed image the scenarios push: one that verifies, and one by a signer nobody trusts. */
export type SignedImage = 'signed' | 'signed-by-a-stranger';

/** Who built the `signed` image, and from what, as its attested provenance says. */
export const SCENARIO_BUILD = {
  builder: 'https://ci.specs.example/builder',
  source: 'git+https://git.specs.example/app@refs/heads/main',
};

/** Who signed the images that verify, as their certificate names them. */
export const SCENARIO_SIGNER = {
  identity: 'signer@specs.example',
  issuer: 'https://issuer.specs.example',
};

function signedFile(name: string): Buffer {
  return readFileSync(join(SIGNED, name));
}

/**
 * Attaches the Sigstore `bundle` to `manifest` in `repository`, as cosign attaches one: a referrer;
 * answers the referrer's digest.
 */
async function attached(
  request: APIRequestContext,
  bearer: string,
  repository: string,
  manifest: Buffer,
  bundle: Buffer,
): Promise<string> {
  const empty = Buffer.from('{}');
  const [bundleDigest, emptyDigest] = [
    await pushedBlob(request, bearer, repository, bundle),
    await pushedBlob(request, bearer, repository, empty),
  ];
  const referrer = Buffer.from(
    JSON.stringify({
      schemaVersion: 2,
      mediaType: OCI_MANIFEST,
      artifactType: SIGSTORE_BUNDLE,
      config: {
        mediaType: 'application/vnd.oci.empty.v1+json',
        digest: emptyDigest,
        size: empty.length,
      },
      layers: [{ mediaType: SIGSTORE_BUNDLE, digest: bundleDigest, size: bundle.length }],
      subject: { mediaType: OCI_MANIFEST, digest: digestOf(manifest), size: manifest.length },
    }),
  );
  const answer = await request.put(`/v2/${repository}/manifests/${digestOf(referrer)}`, {
    headers: { authorization: `Bearer ${bearer}`, 'content-type': OCI_MANIFEST },
    data: referrer,
  });
  expect(answer.status(), await answer.text()).toBe(201);
  return digestOf(referrer);
}

/**
 * Pushes `image` to `repository` under `tag`, as the principal `app` is signed in as, with its
 * signature attached as cosign attaches a Sigstore bundle; answers its digest.
 */
export async function pushedSigned(
  app: APIRequestContext,
  principal: string,
  repository: string,
  tag: string,
  image: SignedImage,
): Promise<string> {
  const request = await requests.newContext({ baseURL: REGISTRY });
  const bearer = await bearerFor(app, request, principal, repository);
  const put = async (reference: string, mediaType: string, content: Buffer) => {
    const answer = await request.put(`/v2/${repository}/manifests/${reference}`, {
      headers: { authorization: `Bearer ${bearer}`, 'content-type': mediaType },
      data: content,
    });
    expect(answer.status(), await answer.text()).toBe(201);
  };
  const manifest = signedFile(`${image}.manifest.json`);
  const { config, layers } = JSON.parse(manifest.toString()) as {
    config: { digest: string };
    layers: { digest: string }[];
  };
  for (const { digest } of [config, ...layers]) {
    await pushedBlob(request, bearer, repository, signedFile(`blobs/${digest.slice(7)}`));
  }
  await put(tag, OCI_MANIFEST, manifest);
  await attached(request, bearer, repository, manifest, signedFile(`${image}.bundle.json`));
  await request.dispose();
  return digestOf(manifest);
}

/** The SLSA provenance of the `signed` image: as `SCENARIO_SIGNER` attested it, or altered since. */
export type Provenance = 'provenance' | 'altered-provenance';

/**
 * Attaches `provenance`, a statement about the `signed` image, to `image`, already pushed to
 * `repository`; answers the digest of what holds it, the referrer.
 */
export async function attachedProvenance(
  app: APIRequestContext,
  principal: string,
  repository: string,
  image: SignedImage,
  provenance: Provenance,
): Promise<string> {
  const request = await requests.newContext({ baseURL: REGISTRY });
  const bearer = await bearerFor(app, request, principal, repository);
  const referrer = await attached(
    request,
    bearer,
    repository,
    signedFile(`${image}.manifest.json`),
    signedFile(`${provenance}.bundle.json`),
  );
  await request.dispose();
  return referrer;
}
