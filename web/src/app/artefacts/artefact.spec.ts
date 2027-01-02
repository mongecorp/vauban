import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { withSigns } from '@shared/sign.testing';
import { provideRouter } from '@angular/router';
import { Clipboard } from '@angular/cdk/clipboard';
import { ApiHome } from '@core/api-home/api-home';
import { signal } from '@angular/core';
import { FrameState } from '../shell/frame-state';
import { TrailName } from '../shell/trail-name';
import { Artefact } from './artefact';
import { dismissToasts, toasted } from '@core/toasts/toasts.testing';
import { pressWhileBusy } from '@shared/sending.testing';

const TEMPLATE = { method: 'GET', href: '/api/artefacts/{digest}' };
const DIGEST = `sha256:${'4f2a9c0e'.repeat(8)}`;
const READ = `/api/artefacts/${encodeURIComponent(DIGEST)}`;

const OK = { status: 200, statusText: 'OK' };
const NOT_FOUND = { status: 404, statusText: 'Not Found' };

function placement(repository: string, overrides: object = {}) {
  return {
    repository,
    tags: ['1.4.2'],
    pushedAt: '2026-12-01T09:00:00Z',
    isReleased: false,
    links: {
      promotionTargets: {
        method: 'GET',
        href: `/api/artefacts/${DIGEST}/promotion-targets?from=${repository}`,
      },
    },
    ...overrides,
  };
}

type Placement = { repository: string; links: { promotionTargets?: { href: string } } };

function artefact(overrides: object = {}) {
  return {
    digest: DIGEST,
    mediaType: 'application/vnd.oci.image.manifest.v1+json',
    placements: [placement('team/app'), placement('released/app', { isReleased: true, tags: [] })],
    links: { self: { method: 'GET', href: READ } },
    ...overrides,
  };
}

describe('Artefact', () => {
  let server: HttpTestingController;

  beforeEach(() => dismissToasts());

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances: { artefact: TEMPLATE } });
    await loading;
  });

  afterEach(() => server.verify());

  async function settled(fixture: ComponentFixture<Artefact>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  /**
   * Opens the page; each placement's promotion targets are answered from `targets`, or none, with
   * the server's explanation from `explanations`, if any.
   */
  async function opened(
    answer: object = artefact(),
    status = OK,
    targets: Record<string, object[]> = {},
    explanations: Record<string, string> = {},
  ) {
    const fixture = TestBed.createComponent(Artefact);
    fixture.componentRef.setInput('digest', DIGEST);
    fixture.detectChanges();
    server.expectOne({ method: 'GET', url: READ }).flush(answer, status);
    await settled(fixture);
    const held = (answer as { placements?: Placement[] }).placements ?? [];
    for (const { repository, links } of held) {
      if (links.promotionTargets) {
        server
          .expectOne({ method: 'GET', url: links.promotionTargets.href })
          .flush({ targets: targets[repository] ?? [], explanation: explanations[repository] }, OK);
      }
    }
    await settled(fixture);
    return fixture;
  }

  function page(fixture: ComponentFixture<Artefact>): string {
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
  }

  function placements(fixture: ComponentFixture<Artefact>): string[] {
    return Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll('[aria-labelledby="held-in"] li'),
    ).map((item) => item.textContent?.replace(/\s+/g, ' ').trim() ?? '');
  }

  function crossing(fixture: ComponentFixture<Artefact>) {
    const drawn = (fixture.nativeElement as HTMLElement).querySelector('vb-artefact-crossing');
    const placeOf = (name: string) =>
      Array.from(drawn?.querySelector(`img[src*="${name}"]`)?.parentElement?.classList ?? []).find(
        (each) => each.startsWith('left-'),
      );
    return drawn ? { cart: placeOf('cart'), portcullis: placeOf('portcullis') } : undefined;
  }

  function heading(fixture: ComponentFixture<Artefact>): string {
    return (fixture.nativeElement as HTMLElement).querySelector('h1')?.textContent?.trim() ?? '';
  }

  function facts(fixture: ComponentFixture<Artefact>): string {
    const fact = (fixture.nativeElement as HTMLElement).querySelector(
      '[aria-label="Composition"] li',
    );
    return Array.from(fact?.children ?? [], (part) =>
      withSigns(part).textContent?.replace(/\s+/g, ' ').trim(),
    )
      .filter(Boolean)
      .join(' ');
  }

  it('is titled by the first tag where it is held, as the repository’s last segment and the tag', async () => {
    const fixture = await opened();

    expect(heading(fixture)).toBe('app:1.4.2');
  });

  function announced(fixture: ComponentFixture<Artefact>): string {
    return (
      (fixture.nativeElement as HTMLElement)
        .querySelector('[role="status"].sr-only')
        ?.textContent?.trim() ?? ''
    );
  }

  it('announces its title once it is read, the heading having been focused before it', async () => {
    const fixture = await opened();

    expect(announced(fixture)).toBe('app:1.4.2');
  });

  it('announces no title when it cannot be read', async () => {
    const fixture = await opened(
      { type: 'about:blank', detail: 'No artefact you may read is known by this digest.' },
      NOT_FOUND,
    );

    expect(announced(fixture)).toBe('');
  });

  it('is titled by the repository’s last segment when it carries no tag', async () => {
    const fixture = await opened(artefact({ placements: [placement('team/web', { tags: [] })] }));

    expect(heading(fixture)).toBe('web');
  });

  /** Opens a multi-arch image's page, the server answering that it lists `images`. */
  async function listing(images: object[], count = images.length): Promise<string[]> {
    const offered = { method: 'GET', href: `/api/artefacts/${DIGEST}/images` };
    const self = { method: 'GET', href: READ };
    const fixture = await opened(artefact({ links: { self, images: offered } }));
    server.expectOne({ method: 'GET', url: offered.href }).flush({ count, images }, OK);
    await settled(fixture);
    const section = (fixture.nativeElement as HTMLElement).querySelector(
      '[aria-labelledby="images"]',
    );
    return Array.from(section?.querySelectorAll('h2, li span, li a, li p') ?? []).map(
      (part) => part.textContent?.replace(/\s+/g, ' ').trim() ?? '',
    );
  }

  const LISTED = 'sha256:4f2a91c4e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0';

  it('lists the images of a multi-arch image, and every repository that holds each', async () => {
    const said = await listing([
      {
        digest: LISTED,
        platform: 'linux/amd64',
        heldIn: ['dockerhub', 'released/web'],
        notHeldIn: [],
        links: { self: { method: 'GET', href: `/api/artefacts/${LISTED}` } },
      },
    ]);

    expect(said).toEqual([
      'Lists 1 image',
      'linux/amd64',
      'sha256:4f2a91c4e7b1',
      'Held locally in dockerhub and released/web',
    ]);
    const link = document.querySelector('[aria-labelledby="images"] a');
    expect(link?.getAttribute('title')).toBe(LISTED);
    expect(decodeURIComponent(link?.getAttribute('href') ?? '')).toBe(`/artefacts/${LISTED}`);
  });

  it('says which repository lacks an image, and whether pulling it downloads it', async () => {
    const said = await listing([
      {
        digest: LISTED,
        heldIn: [],
        notHeldIn: [
          {
            repository: 'dockerhub/library/alpine',
            isDownloadedWhenPulled: true,
            upstream: 'https://registry-1.docker.io/library/alpine',
          },
          { repository: 'team/app', isDownloadedWhenPulled: false },
        ],
        links: {},
      },
    ]);

    expect(said).toEqual([
      'Lists 1 image',
      'No platform',
      'sha256:4f2a91c4e7b1',
      'Not held locally in dockerhub/library/alpine yet: it is downloaded from registry-1.docker.io/library/alpine when it is first pulled',
      'Not held locally in team/app',
    ]);
    expect(document.querySelector('[aria-labelledby="images"] a')).toBeNull();
  });

  it('says when a multi-arch image lists more images than are shown', async () => {
    const image = { digest: LISTED, heldIn: [], notHeldIn: [], links: {} };

    const said = await listing([image, image], 1001);

    expect(said[0]).toBe('Lists 1,001 images');
    expect(document.querySelector('[aria-labelledby="images"]')?.textContent).toContain(
      'Only the first 2 are shown.',
    );
  });

  it('does not say images are left out when each is shown', async () => {
    await listing([{ digest: LISTED, heldIn: [], notHeldIn: [], links: {} }]);

    expect(document.querySelector('[aria-labelledby="images"]')?.textContent).not.toContain(
      'Only the first',
    );
  });

  it('says a remote repository holds a local copy, and where it was downloaded from', async () => {
    const upstream = 'https://registry-1.docker.io/library/alpine';
    const fixture = await opened(
      artefact({
        placements: [placement('dockerhub/library/alpine', { upstream }), placement('team/app')],
      }),
    );

    const [remote, local] = placements(fixture);
    expect(remote).toContain('downloaded 2026-12-01 09:00 UTC');
    expect(remote).toContain('A local copy, downloaded from registry-1.docker.io/library/alpine.');
    expect(local).toContain('pushed 2026-12-01 09:00 UTC');
    expect(local).not.toContain('downloaded');
  });

  const FOUND_IN_IMAGE = {
    advisory: 'ALPINE-CVE-2023-42363',
    feed: 'Alpine',
    component: 'pkg:apk/alpine/busybox@1.36.1-r0',
    path: 'lib/apk/db/installed',
    isVersionCompared: true,
    isFeedSynced: true,
  };

  /** Opens a multi-arch image's page, the server answering `images` as what is found in each. */
  async function foundIn(images: object[], waived: object[] = []) {
    const offered = (facet: string) => ({ method: 'GET', href: `${READ}/${facet}` });
    const links = {
      self: { method: 'GET', href: READ },
      images: offered('images'),
      findings: offered('findings'),
      waivers: offered('waivers'),
    };
    const fixture = await opened(artefact({ links }));
    server.expectOne(links.images.href).flush({ count: 0, images: [] }, OK);
    server.expectOne(links.findings.href).flush({ findings: [], images }, OK);
    server
      .expectOne(links.waivers.href)
      .flush({ repositories: [{ repository: 'team/app', waivers: waived }] }, OK);
    await settled(fixture);
    return fixture;
  }

  function imageFindings(digest: string, platform: string, overrides: object = {}) {
    return {
      digest,
      platform,
      isHeld: true,
      comparison: { components: 16, uncompared: 0, uncomparedSystems: [] },
      findings: [FOUND_IN_IMAGE],
      links: {},
      ...overrides,
    };
  }

  function tabs(fixture: ComponentFixture<Artefact>): (string | undefined)[] {
    return Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll('[role="tab"]'),
      (each) => each.textContent?.replace(/\s+/g, ' ').trim(),
    );
  }

  it('opens a multi-arch image on what is found in its images, a finding they share counted once', async () => {
    const fixture = await foundIn([
      imageFindings(LISTED, 'linux/amd64'),
      imageFindings(OTHER, 'linux/arm64'),
    ]);

    expect(tabs(fixture)).toEqual(['Findings 1']);
    expect(tab(fixture, 'Findings')?.getAttribute('aria-selected')).toBe('true');
    expect(panel(fixture, 'Findings')).toMatch(
      /linux\/amd64.*ALPINE-CVE-2023-42363.*linux\/arm64.*ALPINE-CVE-2023-42363/,
    );
  });

  it('says how many images are not held locally, and never that no advisory affects them', async () => {
    const away = { isHeld: false, comparison: undefined, findings: [] };

    const fixture = await foundIn([
      imageFindings(LISTED, 'linux/amd64', { findings: [] }),
      imageFindings(OTHER, 'linux/arm64', away),
    ]);

    const said = panel(fixture, 'Findings');
    expect(said).toContain(
      '1 of the images it lists is not held locally, so its findings are not known.',
    );
    expect(said).toMatch(/linux\/amd64\s*No known advisory affects it/);
    expect(said).not.toContain('linux/arm64');
  });

  it('does not say an image no component is recorded of is free of advisories', async () => {
    const unread = { comparison: undefined, findings: [] };

    const fixture = await foundIn([imageFindings(LISTED, 'linux/amd64', unread)]);

    const said = panel(fixture, 'Findings');
    expect(said).toContain(
      'No component is recorded of this image, so its findings are not known.',
    );
    expect(said).not.toContain('No known advisory');
  });

  it('offers the waivers of a multi-arch image once one names it', async () => {
    const waiver = {
      id: 'w1',
      advisory: 'GHSA-7fh5-64p2-3v2j',
      justification: 'Never loaded.',
      expiresAt: '2027-02-01T00:00:00Z',
    };

    const fixture = await foundIn([imageFindings(LISTED, 'linux/amd64')], [waiver]);

    expect(tabs(fixture)).toEqual(['Findings 1', 'Waivers']);
  });

  const OTHER = `sha256:${'0c9e4f2a'.repeat(8)}`;

  it('forgets what it read of one artefact once another is opened', async () => {
    const images = { method: 'GET', href: `/api/artefacts/${DIGEST}/images` };
    const links = { self: { method: 'GET', href: READ }, images };
    const fixture = await opened(artefact({ links }));
    const late = server.expectOne({ method: 'GET', url: images.href });

    fixture.componentRef.setInput('digest', OTHER);
    fixture.detectChanges();
    expect(late.cancelled).toBe(true);
    expect(fixture.nativeElement.querySelector('[aria-labelledby="held-in"]')).toBeNull();
    server
      .expectOne({ method: 'GET', url: `/api/artefacts/${encodeURIComponent(OTHER)}` })
      .flush(artefact({ digest: OTHER, placements: [placement('team/web', { links: {} })] }));
    await settled(fixture);

    expect(placements(fixture)).toHaveLength(1);
    expect(placements(fixture)[0]).toContain('team/web');
    expect(document.querySelector('[role="alert"]')).toBeNull();
  });

  it('lists no images for an image built for one platform', async () => {
    await opened();

    expect(document.querySelector('[aria-labelledby="images"]')).toBeNull();
  });

  /** An npm version's tarball: no promotion moves it, so none is offered. */
  function tarball() {
    return artefact({
      mediaType: 'application/vnd.vauban.npm.tarball+gzip',
      placements: [
        placement('npm-released', {
          tags: ['latest'],
          package: { name: '@acme/ui', version: '2.3.1' },
          links: {},
        }),
      ],
    });
  }

  it('is titled by package and version when it is an npm version', async () => {
    const fixture = await opened(tarball());

    expect(heading(fixture)).toBe('@acme/ui@2.3.1');
  });

  it('says in words that an npm version is a package tarball', async () => {
    const fixture = await opened(tarball());

    expect([
      page(fixture).includes('npm package tarball'),
      page(fixture).includes('application/vnd.vauban.npm.tarball+gzip'),
    ]).toEqual([true, false]);
  });

  /** A Maven release's main jar: no promotion moves it either. */
  function mainJar() {
    return artefact({
      mediaType: 'application/java-archive',
      placements: [
        placement('maven-releases', {
          tags: [],
          package: { name: 'com.acme:billing-core', version: '2.4.0' },
          links: {},
        }),
      ],
    });
  }

  it('is titled by group, artifact and version when it is a Maven release', async () => {
    const fixture = await opened(mainJar());

    expect(heading(fixture)).toBe('com.acme:billing-core:2.4.0');
  });

  it('says in words that a Maven release is a Maven archive', async () => {
    const fixture = await opened(mainJar());

    expect([
      page(fixture).includes('Maven archive'),
      page(fixture).includes('application/java-archive'),
    ]).toEqual([true, false]);
  });

  it('is titled by name and version and said to be a crate when a Cargo repository holds it', async () => {
    const fixture = await opened(
      artefact({
        mediaType: 'application/vnd.vauban.cargo.crate+gzip',
        placements: [
          placement('crates-io', {
            tags: [],
            package: { name: 'serde', version: '1.0.219' },
            links: {},
          }),
        ],
      }),
    );

    expect([
      heading(fixture),
      page(fixture).includes('Rust crate'),
      page(fixture).includes('application/vnd.vauban.cargo.crate+gzip'),
    ]).toEqual(['serde@1.0.219', true, false]);
  });

  /** A Maven release that holds only its pom: there is nothing else to read of it. */
  function pomAlone() {
    return artefact({
      mediaType: 'application/vnd.vauban.maven.pom+xml',
      placements: [
        placement('maven-releases', {
          tags: [],
          package: { name: 'com.acme:billing-parent', version: '3' },
          links: {},
        }),
      ],
    });
  }

  it('titles a Maven release that holds only a pom by its coordinates, and says it is a Maven pom', async () => {
    const fixture = await opened(pomAlone());

    expect([heading(fixture), page(fixture).includes('Maven pom')]).toEqual([
      'com.acme:billing-parent:3',
      true,
    ]);
  });

  it('says there is nothing to judge in a release that holds only a pom, never that it is compliant', async () => {
    const fixture = await opened(pomAlone());

    expect(page(fixture)).toContain(
      'It holds only a pom, so there is nothing to judge: no composition, no findings and no verdict.',
    );
    expect(page(fixture)).toContain('Nothing to judge — it holds only a pom');
    expect(page(fixture)).not.toMatch(/Compliant|As of|Pending/);
  });

  it('says there is nothing to judge, and offers no facet, where the server offers no verdict, composition or findings', async () => {
    const fixture = await opened(artefact({ links: { self: { method: 'GET', href: READ } } }));

    expect(page(fixture)).toContain('there is nothing to judge');
    expect((fixture.nativeElement as HTMLElement).querySelectorAll('[role=tab]')).toHaveLength(0);
  });

  it('offers no facet of a release that holds only a pom', async () => {
    const fixture = await opened(pomAlone());

    expect((fixture.nativeElement as HTMLElement).querySelectorAll('[role=tab]')).toHaveLength(0);
  });

  it('says nothing of promotion for what no promotion moves', async () => {
    const fixture = await opened(tarball());

    expect(page(fixture)).not.toContain('Promotion');
  });

  it('is titled Artefact when it cannot be read', async () => {
    const fixture = await opened(
      { type: 'about:blank', detail: 'No artefact you may read is known by this digest.' },
      NOT_FOUND,
    );

    expect(heading(fixture)).toBe('Artefact');
  });

  it('names the trail’s last crumb as its title', async () => {
    await opened();

    expect(TestBed.inject(TrailName).name()).toBe('app:1.4.2');
  });

  it('copies the digest in one action', async () => {
    const fixture = await opened();
    const copy = vi.spyOn(TestBed.inject(Clipboard), 'copy').mockReturnValue(true);

    Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('button'))
      .find((button) => button.textContent?.trim() === 'Copy the digest')
      ?.click();

    expect(copy).toHaveBeenCalledWith(DIGEST);
  });

  it('names how many repositories you may read hold it', async () => {
    const fixture = await opened();

    expect(page(fixture)).toContain('In 2 repositories');
  });

  it('reads the artefact at the address the home’s template gives for its digest', async () => {
    const fixture = await opened();

    expect(page(fixture)).toContain(DIGEST);
    expect(page(fixture)).toContain('application/vnd.oci.image.manifest.v1+json');
  });

  it('names each repository you may read that holds it, with its tags and when it was pushed', async () => {
    const fixture = await opened();

    expect(placements(fixture)).toEqual([
      expect.stringMatching(/team\/app.*1\.4\.2.*2026-12-01 09:00 UTC/),
      expect.stringMatching(/released\/app.*2026-12-01 09:00 UTC/),
    ]);
  });

  it('marks where it is held by an immutable repository as released', async () => {
    const fixture = await opened();

    expect(placements(fixture)[0]).not.toContain('Released');
    expect(placements(fixture)[1]).toContain('Released');
  });

  it('says no artefact you may read is known by the digest when the server knows none', async () => {
    const fixture = await opened(
      {
        type: 'about:blank',
        detail: 'No artefact you may read is known by this digest.',
        status: 404,
      },
      NOT_FOUND,
    );

    expect(page(fixture)).toContain('No artefact you may read is known by this digest.');
  });

  const VERDICTS = { method: 'GET', href: `${READ}/verdicts` };
  const AS_OF = { advisorySet: 42, policyVersion: 3, waiverSet: 7 };

  async function judged(verdicts: object[]) {
    const fixture = await opened(
      artefact({ links: { self: { method: 'GET', href: READ }, verdicts: VERDICTS } }),
    );
    server.expectOne({ method: 'GET', url: VERDICTS.href }).flush({ verdicts }, OK);
    await settled(fixture);
    return fixture;
  }

  function heldIn(fixture: ComponentFixture<Artefact>, repository: string): string {
    return placements(fixture).find((held) => held.startsWith(repository)) ?? '';
  }

  it('says the verdict a pull from each repository would meet, and against which inputs', async () => {
    const fixture = await judged([{ repository: 'team/app', verdict: 'compliant', asOf: AS_OF }]);

    expect(heldIn(fixture, 'team/app')).toMatch(
      /team\/app.*Compliant.*advisory set 42, policy version 3, waiver set 7/,
    );
  });

  it('says beside a verdict how many of its components were not compared with any advisory', async () => {
    const fixture = await judged([
      {
        repository: 'team/app',
        verdict: 'compliant',
        asOf: AS_OF,
        comparison: { components: 101, uncompared: 61, uncomparedSystems: ['Ubuntu'] },
      },
    ]);

    expect(heldIn(fixture, 'team/app')).toContain(
      '61 of its 101 components not compared with any advisory.',
    );
  });

  async function besideVerdict(comparison: object) {
    const fixture = await judged([
      { repository: 'team/app', verdict: 'compliant', asOf: AS_OF, comparison },
    ]);
    return heldIn(fixture, 'team/app');
  }

  it('says beside a verdict that its one component was not compared', async () => {
    expect(await besideVerdict({ components: 1, uncompared: 1, uncomparedSystems: [] })).toContain(
      'Its one component not compared with any advisory.',
    );
  });

  it('says beside a verdict that none of its components was compared', async () => {
    expect(await besideVerdict({ components: 3, uncompared: 3, uncomparedSystems: [] })).toContain(
      'None of its 3 components compared with an advisory.',
    );
  });

  const SBOM = 'sha256:5b0e3c1d2a4f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9';
  const SIGNED_BY_A_SIGNER = {
    identity: 'release@acme.example',
    issuer: 'https://token.actions.githubusercontent.com',
  };

  function supplied(overrides: object = {}) {
    return {
      isJudgedOn: true,
      sbom: SBOM,
      signedBy: SIGNED_BY_A_SIGNER,
      components: 214,
      uncompared: 3,
      ...overrides,
    };
  }

  async function besideSupplied(composition: object | undefined) {
    const fixture = await judged([
      { repository: 'team/app', verdict: 'compliant', asOf: AS_OF, supplied: composition },
    ]);
    return heldIn(fixture, 'team/app');
  }

  it('says beside a verdict that it was judged on the supplied SBOM, whose signer the repository trusts', async () => {
    expect(await besideSupplied(supplied())).toContain(
      'Judged on the supplied SBOM, whose signer team/app trusts.',
    );
  });

  it('says beside a verdict that it was judged on the supplied SBOM, signed with a key the repository trusts', async () => {
    expect(
      await besideSupplied(supplied({ signedBy: { fingerprint: 'sha256:921f1ae0' } })),
    ).toContain('Judged on the supplied SBOM, signed with a key team/app trusts.');
  });

  it('says beside a verdict that the repository did not judge it on the supplied SBOM, and why', async () => {
    const beside = await besideSupplied(supplied({ isJudgedOn: false }));

    expect([
      beside.includes(
        'team/app did not judge it on the supplied SBOM: its licence rules need a composition Vauban read itself.',
      ),
      beside.includes('Judged on the supplied SBOM'),
    ]).toEqual([true, false]);
  });

  it('says beside a verdict how many components of the supplied SBOM were compared with no advisory', async () => {
    const [some, all, none] = [
      await besideSupplied(supplied()),
      await besideSupplied(supplied({ components: 4, uncompared: 4 })),
      await besideSupplied(supplied({ uncompared: 0 })),
    ];

    expect(some).toContain('3 of the 214 components it names were compared with no advisory.');
    expect(all).toContain('4 of the 4 components it names were compared with no advisory.');
    expect(none).not.toContain('compared with no advisory');
  });

  it('says nothing of a supplied SBOM beside a verdict that was not judged on one', async () => {
    expect(await besideSupplied(undefined)).not.toContain('supplied SBOM');
  });

  it('names the advisory set a verdict was judged against without leading to what that set changed', async () => {
    const fixture = await judged([{ repository: 'team/app', verdict: 'compliant', asOf: AS_OF }]);

    expect(placements(fixture)[0]).toContain('As of advisory set 42');
    expect(document.querySelector('a[href^="/advisories"]')).toBeNull();
  });

  function signedIn(repository: string, signature: object) {
    return judged([{ repository, verdict: 'compliant', asOf: AS_OF, signature }]);
  }

  it('says a repository trusts the signer, by identity and issuer', async () => {
    const fixture = await signedIn('team/app', {
      standing: 'trusted',
      identity: 'ci@acme.example',
      issuer: 'https://token.actions.githubusercontent.com',
      isPromisedOnly: false,
    });

    expect(heldIn(fixture, 'team/app')).toContain(
      'team/app trusts its signer, ci@acme.example, identity issued by https://token.actions.githubusercontent.com.',
    );
  });

  it('keeps the trusted signer’s identity and issuer from turning the line around them', async () => {
    const fixture = await signedIn('team/app', {
      standing: 'trusted',
      identity: 'ci@acme.example',
      issuer: 'https://token.actions.githubusercontent.com',
      isPromisedOnly: false,
    });

    const isolated = Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll('[aria-labelledby="held-in"] bdi'),
      (element) => element.textContent?.trim(),
    );
    expect(isolated).toEqual(['ci@acme.example', 'https://token.actions.githubusercontent.com']);
  });

  it('says when the log only promised to include the trusted signature', async () => {
    const fixture = await signedIn('team/app', {
      standing: 'trusted',
      identity: 'ci@acme.example',
      issuer: 'https://token.actions.githubusercontent.com',
      isPromisedOnly: true,
    });

    expect(heldIn(fixture, 'team/app')).toContain(
      'The log only promised to include its signature; no proof of inclusion is kept.',
    );
  });

  const INDEX = 'sha256:7d1c2a3b4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9';

  it('names the index whose signer a repository trusts, when it is trusted through the index listing it', async () => {
    const fixture = await signedIn('team/app', {
      standing: 'trusted',
      identity: 'ci@acme.example',
      issuer: 'https://token.actions.githubusercontent.com',
      index: INDEX,
    });

    expect(heldIn(fixture, 'team/app')).toContain(
      'team/app trusts the signer ci@acme.example, identity issued by https://token.actions.githubusercontent.com, that signed the index sha256:7d1c2a3b4e5f listing it.',
    );
    expect(
      (fixture.nativeElement as HTMLElement).querySelector(`a[href="/artefacts/${INDEX}"]`),
    ).not.toBeNull();
  });

  it('names the index whose key a repository trusts, when it is trusted through the index listing it', async () => {
    const fixture = await signedIn('team/app', {
      standing: 'trusted-key',
      keyFingerprint: 'sha256:921f1ae0',
      index: INDEX,
    });

    expect(heldIn(fixture, 'team/app')).toContain(
      'team/app trusts the key sha256:921f1ae0 that signed the index sha256:7d1c2a3b4e5f listing it.',
    );
    expect(heldIn(fixture, 'team/app')).not.toContain('trusts the key that signed it');
  });

  it('says a repository trusts the key that signed it, by fingerprint', async () => {
    const fixture = await signedIn('team/app', {
      standing: 'trusted-key',
      keyFingerprint: 'sha256:921f1ae0',
    });

    expect(heldIn(fixture, 'team/app')).toContain(
      'team/app trusts the key that signed it, sha256:921f1ae0.',
    );
  });

  it('says when the registry it comes from could not be asked for its signatures, never that it is unsigned', async () => {
    const fixture = await signedIn('team/app', { standing: 'upstream-not-asked' });

    expect(heldIn(fixture, 'team/app')).toContain(
      'The registry it comes from could not be asked for its signatures.',
    );
    expect(heldIn(fixture, 'team/app')).not.toContain('unsigned');
  });

  it('says a repository trusts none of its signers', async () => {
    const fixture = await signedIn('team/app', { standing: 'signed-by-untrusted' });

    expect(heldIn(fixture, 'team/app')).toContain('team/app trusts none of its signers.');
  });

  it('says a repository trusts none of the keys that signed it', async () => {
    const fixture = await signedIn('team/app', { standing: 'signed-with-untrusted-key' });

    expect(heldIn(fixture, 'team/app')).toContain(
      'team/app trusts none of the keys that signed it.',
    );
  });

  it('says nothing under a repository’s verdict of an unsigned artefact, which its signatures say once', async () => {
    const fixture = await signedIn('team/app', { standing: 'unsigned' });

    expect(heldIn(fixture, 'team/app')).not.toContain('unsigned');
  });

  it('says a repository is still checking its signatures against a key it has just declared', async () => {
    const fixture = await signedIn('team/app', { standing: 'check-under-way' });

    expect(heldIn(fixture, 'team/app')).toContain(
      'team/app is still checking its signatures against a key it has just declared.',
    );
  });

  it.each([
    [
      'algorithm-not-accepted',
      'team/app does not accept ECDSA P-256, the algorithm it is signed with.',
    ],
    [
      'log-algorithm-not-accepted',
      'team/app does not accept ECDSA P-256, the algorithm of the log that recorded its signature.',
    ],
    ['algorithm-not-known', 'Which algorithm it is signed with is not read yet.'],
  ])('says what stands against its signature’s algorithm: %s', async (standing, said) => {
    const fixture = await signedIn('team/app', { standing, algorithm: 'ecdsa-p256' });

    expect(heldIn(fixture, 'team/app')).toContain(said);
  });

  it('says of a verdict kept before keys were checked that its signatures were not checked against them', async () => {
    const fixture = await signedIn('team/app', { standing: 'keys-not-verified' });

    expect(heldIn(fixture, 'team/app')).toContain(
      'team/app trusted public keys alone, which Vauban did not yet check signatures against.',
    );
  });

  it('is held at the last wall where every repository refuses it, and through once all serve it', async () => {
    const refused = await judged([
      { repository: 'released/app', verdict: 'non-compliant', asOf: AS_OF },
    ]);
    expect(crossing(refused)).toEqual({ cart: 'left-[54.82%]', portcullis: 'left-[67.5%]' });

    const passed = await judged([
      { repository: 'released/app', verdict: 'compliant', asOf: AS_OF },
    ]);
    expect(crossing(passed)).toEqual({ cart: 'left-[71.96%]', portcullis: undefined });
  });

  it('is not drawn on its way where its repositories disagree', async () => {
    const fixture = await judged([
      { repository: 'released/app', verdict: 'non-compliant', asOf: AS_OF },
      { repository: 'team/app', verdict: 'compliant', asOf: AS_OF },
    ]);

    expect(crossing(fixture)).toBeUndefined();
  });

  it('names the rule, advisory and component that make it non-compliant', async () => {
    const fixture = await judged([
      {
        repository: 'released/app',
        verdict: 'non-compliant',
        asOf: AS_OF,
        refusal: {
          rule: 'no-critical',
          advisory: 'CVE-2026-1234',
          component: 'pkg:deb/debian/openssl@3.0.9-1',
        },
      },
    ]);

    expect(heldIn(fixture, 'released/app')).toMatch(
      /Non-compliant.*no-critical.*CVE-2026-1234.*pkg:deb\/debian\/openssl@3\.0\.9-1/,
    );
  });

  it('says an unevaluable artefact is served without a policy check, and why, never as refused', async () => {
    const fixture = await judged([
      {
        repository: 'team/app',
        verdict: 'unevaluable',
        asOf: AS_OF,
        unevaluable: 'composition-unknown',
      },
    ]);

    expect(heldIn(fixture, 'team/app')).toContain('Not evaluated — served without a policy check');
    expect(heldIn(fixture, 'team/app')).toContain(
      'Not evaluated because its composition is unknown. This is not a policy refusal.',
    );
    expect(heldIn(fixture, 'team/app')).not.toContain('Non-compliant');
  });

  it('says each image an index lists is judged on its own, never that its composition is unknown', async () => {
    const fixture = await judged([
      { repository: 'team/app', verdict: 'judged-by-image', asOf: AS_OF },
    ]);

    expect(heldIn(fixture, 'team/app')).toMatch(
      /Judged image by image.*Each image it lists is judged on its own\./,
    );
  });

  it('says an artefact whose composition is not recorded yet is pending, never as not evaluated', async () => {
    const fixture = await judged([
      {
        repository: 'team/app',
        verdict: 'pending',
        asOf: AS_OF,
        unevaluable: 'composition-not-recorded',
      },
    ]);

    expect(heldIn(fixture, 'team/app')).toContain('Pending: its composition is not recorded yet.');
    expect(heldIn(fixture, 'team/app')).not.toContain('Not evaluated');
  });

  it('says a signature beside its image is attached to it, and claims nothing was judged', async () => {
    const image = `sha256:${'4f2a9c0e7b1d'.padEnd(64, '0')}`;
    const fixture = await judged([
      { repository: 'team/app', verdict: 'attached', attachedTo: image, asOf: AS_OF },
    ]);

    const said = heldIn(fixture, 'team/app');
    expect(said).toContain('Attached to an image — not judged');
    expect(said).toMatch(
      /only signatures or attestations about the image\s+sha256:4f2a9c0e7b1d\s*, and is served with it\./,
    );
    expect(said).not.toMatch(/advisory set|Compliant|Refused/);
    const link = (fixture.nativeElement as HTMLElement).querySelector<HTMLAnchorElement>(
      '[aria-labelledby="held-in"] a',
    );
    expect([link?.getAttribute('href'), link?.title]).toEqual([`/artefacts/${image}`, image]);
  });

  const COMPOSITION = { method: 'GET', href: `${READ}/composition` };
  const OPENSSL = {
    name: 'openssl',
    version: '3.0.9-1',
    purl: 'pkg:deb/debian/openssl@3.0.9-1',
    layer: 'sha256:9b0a',
    path: 'var/lib/dpkg/status',
    licence: 'Apache-2.0',
  };

  async function composed(composition: object) {
    const fixture = await opened(
      artefact({ links: { self: { method: 'GET', href: READ }, composition: COMPOSITION } }),
    );
    server.expectOne({ method: 'GET', url: COMPOSITION.href }).flush(composition, OK);
    await settled(fixture);
    return fixture;
  }

  function tab(fixture: ComponentFixture<Artefact>, name: string): HTMLButtonElement | undefined {
    return Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll<HTMLButtonElement>('[role="tab"]'),
    ).find((each) => each.textContent?.trim().startsWith(name));
  }

  function panel(fixture: ComponentFixture<Artefact>, name: string): string {
    const controlled = tab(fixture, name)?.getAttribute('aria-controls');
    return (
      (fixture.nativeElement as HTMLElement)
        .querySelector(`[id="${controlled}"]`)
        ?.textContent?.replace(/\s+/g, ' ') ?? ''
    );
  }

  function composition(fixture: ComponentFixture<Artefact>): string {
    return panel(fixture, 'Composition');
  }

  async function suppliedIn(repositories: string[], composition: object | undefined) {
    return judged(
      repositories.map((repository) => ({
        repository,
        verdict: 'compliant',
        asOf: AS_OF,
        supplied: composition,
      })),
    );
  }

  it('says above its components that its composition was supplied as an SBOM, and by whom', async () => {
    const fixture = await suppliedIn(['team/app'], supplied());

    expect(composition(fixture)).toContain(
      'Vauban could not read its composition; it was supplied as an SBOM, signed by release@acme.example, identity issued by https://token.actions.githubusercontent.com. See the SBOM',
    );
  });

  it('says its composition was supplied as an SBOM signed with a key, naming the key', async () => {
    const fixture = await suppliedIn(
      ['team/app'],
      supplied({ signedBy: { fingerprint: 'sha256:921f1ae0' } }),
    );

    expect(composition(fixture)).toContain(
      'Vauban could not read its composition; it was supplied as an SBOM, signed with a key, sha256:921f1ae0.',
    );
  });

  it('leads from a supplied composition to the SBOM it was supplied as', async () => {
    const fixture = await suppliedIn(['team/app'], supplied());

    const link = (fixture.nativeElement as HTMLElement).querySelector(
      `a[href="/artefacts/${SBOM}"]`,
    );
    expect(link?.textContent?.trim()).toBe('See the SBOM');
  });

  it('says once that its composition was supplied, whichever repositories were judged on it', async () => {
    const fixture = await suppliedIn(['team/app', 'team/web'], supplied());

    expect(composition(fixture).split('supplied as an SBOM').length - 1).toBe(1);
  });

  it('says nothing of a supplied composition where none stands in', async () => {
    const fixture = await suppliedIn(['team/app'], undefined);

    expect(composition(fixture)).not.toContain('supplied as an SBOM');
  });

  it('states a complete composition with how many components it holds', async () => {
    const fixture = await composed({ quality: 'complete', components: [OPENSSL, OPENSSL] });

    expect(facts(fixture)).toBe('✓ Composition complete · 2 components');
  });

  it('states a partial composition with how many components were read', async () => {
    const fixture = await composed({
      quality: 'partial',
      components: [OPENSSL],
      partial: [{ path: 'usr/lib/apk/db/installed', detail: 'truncated' }],
    });

    expect(facts(fixture)).toBe('⚠ Composition partial · 1 component read');
  });

  it('states an unknown composition', async () => {
    const fixture = await composed({
      quality: 'unknown',
      components: [],
      unknown: { reason: 'limit-crossed', explanation: 'Too many entries.' },
    });

    expect(facts(fixture)).toBe('? Composition unknown');
  });

  it('stops at the first wall when its composition is unknown', async () => {
    const fixture = await composed({
      quality: 'unknown',
      components: [],
      unknown: { reason: 'limit-crossed', explanation: 'Too many entries.' },
    });

    expect(crossing(fixture)).toEqual({ cart: 'left-[6.61%]', portcullis: 'left-[26.07%]' });
  });

  it('states a composition not recorded yet', async () => {
    const fixture = await composed({ quality: 'pending', components: [] });

    expect(facts(fixture)).toBe('Composition not recorded yet');
  });

  it('says of what Vauban reads nothing inside that it does not read it, and announces nothing', async () => {
    const fixture = await composed({ quality: 'not-read', components: [] });

    expect(facts(fixture)).toBe('Vauban does not read what is inside this kind of artefact.');
  });

  it('says that reading its composition failed, once that was given up', async () => {
    const fixture = await composed({ quality: 'given-up', components: [] });

    expect(facts(fixture)).toBe(
      '⚠ Reading its composition failed. Nothing will be read again by itself.',
    );
  });

  it('says of a multi-arch image that each image it lists has its own composition', async () => {
    const fixture = await composed({ quality: 'per-image', components: [] });

    expect(facts(fixture)).toBe('Each image it lists has its own composition.');
  });

  /** An artefact with nothing recorded, of `quality`, whose publisher supplied a signed SBOM. */
  async function suppliedFor(quality: string) {
    const answered = { quality, components: [] };
    const fixture = await opened(
      artefact({
        links: {
          self: { method: 'GET', href: READ },
          composition: COMPOSITION,
          verdicts: VERDICTS,
        },
      }),
    );
    server.expectOne({ method: 'GET', url: COMPOSITION.href }).flush(answered, OK);
    server.expectOne({ method: 'GET', url: VERDICTS.href }).flush(
      {
        verdicts: [
          { repository: 'team/app', verdict: 'compliant', asOf: AS_OF, supplied: supplied() },
        ],
      },
      OK,
    );
    await settled(fixture);
    return fixture;
  }

  it.each(['not-read', 'given-up'])(
    'says that a composition was supplied where Vauban has none to read: %s',
    async (quality) => {
      const fixture = await suppliedFor(quality);

      expect(facts(fixture)).toBe('Composition supplied as a signed SBOM');
    },
  );

  it('says of what Vauban reads nothing inside that its composition was supplied, not that reading it failed', async () => {
    const fixture = await suppliedFor('not-read');

    expect(composition(fixture)).toContain(
      'Vauban does not read its composition; it was supplied as an SBOM, signed by release@acme.example',
    );
  });

  it('lists the components it is made of, each by name, version and package URL', async () => {
    const fixture = await composed({ quality: 'complete', components: [OPENSSL] });

    expect(composition(fixture)).toMatch(/openssl.*3\.0\.9-1.*pkg:deb\/debian\/openssl@3\.0\.9-1/);
  });

  it('says a completely read artefact without packages contains none', async () => {
    const fixture = await composed({ quality: 'complete', components: [] });

    expect(composition(fixture)).toContain('It contains no packages.');
  });

  it('explains in place why its composition is unknown, rather than listing nothing', async () => {
    const fixture = await composed({
      quality: 'unknown',
      components: [],
      unknown: {
        reason: 'limit-crossed',
        explanation: 'Reading layer sha256:9b0a crossed the entry count limit.',
      },
    });

    expect(page(fixture)).toContain(
      'Its composition is unknown: Reading layer sha256:9b0a crossed the entry count limit.',
    );
    expect(composition(fixture)).not.toContain('It contains no packages.');
  });

  it('names each record it could not read when its composition is partial', async () => {
    const fixture = await composed({
      quality: 'partial',
      components: [OPENSSL],
      partial: [{ path: 'usr/lib/apk/db/installed', detail: 'truncated' }],
    });

    expect(page(fixture)).toMatch(
      /Its composition was only partly read\. Findings below are from what could be parsed; absence is not evidence\..*usr\/lib\/apk\/db\/installed.*truncated/,
    );
  });

  const FINDINGS = { method: 'GET', href: `${READ}/findings` };
  const WAIVERS = { method: 'GET', href: `${READ}/waivers` };

  async function read(links: object, answers: [string, object][]) {
    const fixture = await opened(
      artefact({ links: { self: { method: 'GET', href: READ }, verdicts: VERDICTS, ...links } }),
    );
    server.expectOne({ method: 'GET', url: VERDICTS.href }).flush({ verdicts: [] }, OK);
    for (const [url, answer] of answers) {
      server.expectOne({ method: 'GET', url }).flush(answer, OK);
    }
    await settled(fixture);
    return fixture;
  }

  function section(fixture: ComponentFixture<Artefact>, id: string): string {
    return (
      (fixture.nativeElement as HTMLElement)
        .querySelector(`[aria-labelledby="${id}"]`)
        ?.textContent?.replace(/\s+/g, ' ') ?? ''
    );
  }

  it('lists each advisory that affects it, with its severity, component and fix', async () => {
    const fixture = await read({ findings: FINDINGS }, [
      [
        FINDINGS.href,
        {
          findings: [
            {
              advisory: 'CVE-2026-1234',
              severity: 'HIGH',
              component: 'pkg:deb/debian/openssl@3.0.9-1',
              path: 'var/lib/dpkg/status',
              feed: 'osv',
              fixedVersion: '3.0.13-1',
              isVersionCompared: true,
              isFeedSynced: true,
            },
            {
              advisory: 'CVE-2026-5678',
              component: 'pkg:deb/debian/zlib@1.2.13',
              path: 'var/lib/dpkg/status',
              feed: 'osv',
              isVersionCompared: true,
              isFeedSynced: true,
            },
          ],
        },
      ],
    ]);

    expect(panel(fixture, 'Findings')).toMatch(
      /CVE-2026-1234.*High.*openssl@3\.0\.9-1.*Fixed in 3\.0\.13-1.*CVE-2026-5678.*No fixed version is known yet/,
    );
  });

  it('says which CVE a finding is about, and leads to what else it affects', async () => {
    const about = {
      advisory: 'ALPINE-CVE-2023-42363',
      cve: 'CVE-2023-42363',
      component: 'pkg:apk/alpine/busybox@1.36.1-r2',
      path: 'lib/apk/db/installed',
      feed: 'Alpine',
      isVersionCompared: true,
      isFeedSynced: true,
    };
    const fixture = await read({ findings: FINDINGS }, [[FINDINGS.href, { findings: [about] }]]);

    expect(panel(fixture, 'Findings')).toMatch(/ALPINE-CVE-2023-42363\s*about CVE-2023-42363/);
    const link = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('a')).find(
      (a) => a.textContent?.trim() === 'CVE-2023-42363',
    );
    expect(link?.getAttribute('href')).toBe('/affected/CVE-2023-42363');
  });

  it('says the CVSS base score of each finding, or that its advisory states none', async () => {
    const fixture = await read({ findings: FINDINGS }, [
      [
        FINDINGS.href,
        {
          findings: [
            {
              advisory: 'CVE-2026-1234',
              severity: 'CRITICAL',
              score: 10,
              isScoreStated: true,
              component: 'pkg:deb/debian/openssl@3.0.9-1',
              path: 'var/lib/dpkg/status',
              feed: 'osv',
              isVersionCompared: true,
              isFeedSynced: true,
            },
            {
              advisory: 'CVE-2026-5678',
              severity: 'LOW',
              isScoreStated: false,
              component: 'pkg:deb/debian/zlib@1.2.13',
              path: 'var/lib/dpkg/status',
              feed: 'osv',
              isVersionCompared: true,
              isFeedSynced: true,
            },
          ],
        },
      ],
    ]);

    expect(panel(fixture, 'Findings')).toMatch(
      /CVE-2026-1234\s*Critical\s*CVSS base score 10\.0.*CVE-2026-5678\s*Low\s*No CVSS base score stated/,
    );
  });

  it('claims no CVSS base score for a finding whose score is not read yet', async () => {
    const fixture = await read({ findings: FINDINGS }, [
      [
        FINDINGS.href,
        {
          findings: [
            {
              advisory: 'CVE-2026-1234',
              severity: 'HIGH',
              component: 'pkg:deb/debian/openssl@3.0.9-1',
              path: 'var/lib/dpkg/status',
              feed: 'osv',
              isVersionCompared: true,
              isFeedSynced: true,
            },
          ],
        },
      ],
    ]);

    expect(panel(fixture, 'Findings')).not.toContain('CVSS');
  });

  it('says a finding may affect it when its version could not be compared', async () => {
    const fixture = await read({ findings: FINDINGS }, [
      [
        FINDINGS.href,
        {
          findings: [
            {
              advisory: 'CVE-2026-1234',
              component: 'pkg:deb/debian/openssl@3.0.9_1',
              path: 'var/lib/dpkg/status',
              feed: 'osv',
              isVersionCompared: false,
              isFeedSynced: true,
            },
          ],
        },
      ],
    ]);

    expect(panel(fixture, 'Findings')).toContain(
      'Its version could not be compared with the advisory, so it may be affected',
    );
  });

  it('says of a finding known from a feed no longer synced that nothing updates it', async () => {
    const known = {
      advisory: 'DEBIAN-CVE-2026-1234',
      component: 'pkg:deb/debian/openssl@3.0.9-1',
      path: 'var/lib/dpkg/status',
      feed: 'Debian',
      isVersionCompared: true,
      isFeedSynced: false,
    };
    const fixture = await read({ findings: FINDINGS }, [[FINDINGS.href, { findings: [known] }]]);

    expect(panel(fixture, 'Findings')).toContain(
      'Known from Debian, a feed no longer synced: it still counts in the verdict, and nothing updates it.',
    );
  });

  it('says no known advisory affects it when there is no finding', async () => {
    const fixture = await read({ findings: FINDINGS }, [[FINDINGS.href, { findings: [] }]]);

    expect(panel(fixture, 'Findings')).toContain('No known advisory affects it.');
  });

  const A_FINDING = {
    advisory: 'CVE-2026-1234',
    component: 'pkg:deb/debian/openssl@3.0.9-1',
    path: 'var/lib/dpkg/status',
    feed: 'osv',
  };

  async function compared(findings: object[], comparison: object) {
    const fixture = await read({ findings: FINDINGS }, [[FINDINGS.href, { findings, comparison }]]);
    return panel(fixture, 'Findings');
  }

  it('says none of its components was compared with an advisory, and what Vauban holds none for', async () => {
    const said = await compared([], {
      components: 101,
      uncompared: 101,
      uncomparedSystems: ['Ubuntu'],
    });

    expect(said).toContain(
      'None of its 101 components was compared with an advisory: Vauban holds none for Ubuntu.',
    );
    expect(said).not.toContain('No known advisory affects it');
  });

  it('says no advisory affects those compared, and how many others were not compared', async () => {
    const said = await compared([], {
      components: 101,
      uncompared: 61,
      uncomparedSystems: ['Go', 'Ubuntu'],
    });

    expect(said).toContain('No known advisory affects the 40 components compared.');
    expect(said).toContain(
      'The other 61 were not compared with any advisory: Vauban holds none for Go and Ubuntu.',
    );
  });

  it('says how many components were not compared beside the findings', async () => {
    const said = await compared([A_FINDING], {
      components: 101,
      uncompared: 61,
      uncomparedSystems: ['Debian 7', 'Go', 'Ubuntu'],
    });

    expect(said).toContain('CVE-2026-1234');
    expect(said).toContain(
      '61 of its 101 components were not compared with any advisory: Vauban holds none for Debian 7, Go, and Ubuntu.',
    );
  });

  it('says how many were not compared without naming what Vauban does not know a name for', async () => {
    const said = await compared([A_FINDING], {
      components: 3,
      uncompared: 1,
      uncomparedSystems: [],
    });

    expect(said).toContain('1 of its 3 components was not compared with any advisory.');
  });

  it('says nothing more when every component was compared', async () => {
    const said = await compared([], { components: 101, uncompared: 0, uncomparedSystems: [] });

    expect(said).toContain('No known advisory affects it.');
    expect(said).not.toContain('compared');
  });

  const ZLIB = {
    ...OPENSSL,
    name: 'zlib',
    version: '1.2.13',
    purl: 'pkg:deb/debian/zlib@1.2.13',
    licence: 'Zlib',
  };

  async function composedAndFound() {
    return read({ composition: COMPOSITION, findings: FINDINGS }, [
      [COMPOSITION.href, { quality: 'complete', components: [OPENSSL, ZLIB] }],
      [
        FINDINGS.href,
        {
          findings: [
            {
              advisory: 'CVE-2026-1234',
              component: OPENSSL.purl,
              path: OPENSSL.path,
              feed: 'osv',
            },
          ],
        },
      ],
    ]);
  }

  it('sets composition, findings and waivers apart as tabs, the findings counted', async () => {
    const fixture = await composedAndFound();

    expect(
      Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('[role="tab"]'), (each) =>
        each.textContent?.replace(/\s+/g, ' ').trim(),
      ),
    ).toEqual(['Composition', 'Findings 1', 'Waivers']);
  });

  it('opens its composition on the components with findings, saying how many of all', async () => {
    const fixture = await composedAndFound();

    expect(composition(fixture)).toContain('Showing 1 component with findings of 2');
    expect(composition(fixture)).toContain('openssl');
    expect(composition(fixture)).not.toContain('zlib');
  });

  it('shows every component once asked', async () => {
    const fixture = await composedAndFound();

    Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('button'))
      .find((button) => button.textContent?.trim() === 'Show all 2')
      ?.click();
    await settled(fixture);

    expect(composition(fixture)).toContain('zlib');
  });

  const PROVENANCE = { method: 'GET', href: `/api/artefacts/${DIGEST}/provenance` };
  const BUILDER = 'https://github.com/acme/workflows/.github/workflows/build.yml@refs/tags/v3';
  const SOURCE = 'git+https://github.com/acme/app@refs/heads/main';

  function attestation(overrides: object = {}) {
    return {
      digest: `sha256:${'9b8a7c6d'.repeat(8)}`,
      builder: { name: BUILDER, href: BUILDER },
      source: { name: SOURCE },
      verifies: true,
      signedBy: {
        identity: 'ci@acme.example',
        issuer: 'https://token.actions.githubusercontent.com',
      },
      ...overrides,
    };
  }

  async function provenanceOf(answer: object) {
    const fixture = await read({ provenance: PROVENANCE }, [[PROVENANCE.href, answer]]);
    tab(fixture, 'Provenance')?.click();
    await settled(fixture);
    return fixture;
  }

  function stated(fixture: ComponentFixture<Artefact>, term: string) {
    return Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('dt'))
      .find((candidate) => candidate.textContent?.trim() === term)
      ?.nextElementSibling?.textContent?.trim();
  }

  function linkNamed(fixture: ComponentFixture<Artefact>, name: string) {
    return Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('a')).find(
      (anchor) => anchor.textContent?.trim() === name,
    );
  }

  it('sets provenance apart as a tab between composition and findings, when it is offered', async () => {
    const fixture = await read({ provenance: PROVENANCE }, [
      [PROVENANCE.href, { reading: 'not-read-yet', attestations: [] }],
    ]);

    expect(
      Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('[role="tab"]'), (each) =>
        each.textContent?.replace(/\s+/g, ' ').trim(),
      ),
    ).toEqual(['Composition', 'Provenance', 'Findings', 'Waivers']);
  });

  it('claims nothing of a provenance not read yet', async () => {
    const fixture = await provenanceOf({ reading: 'not-read-yet', attestations: [] });

    expect(panel(fixture, 'Provenance')).toContain(
      'Provenance is not read yet. Nothing is claimed until it is.',
    );
  });

  it('says Vauban does not read provenance for an artefact of this kind', async () => {
    const fixture = await provenanceOf({ reading: 'never-read-for-this-kind', attestations: [] });

    expect(panel(fixture, 'Provenance')).toContain(
      'Vauban does not read provenance for this kind of artefact.',
    );
  });

  it('says no provenance is attached when it was read and none was found', async () => {
    const fixture = await provenanceOf({ reading: 'read', attestations: [] });

    expect(panel(fixture, 'Provenance')).toContain(
      'No provenance attestation is attached to this digest. One that a build tool only lists inside a multi-arch image is not signed, and is not read.',
    );
  });

  it('names the builder and the source in full, linked only where the server offers a link', async () => {
    const fixture = await provenanceOf({ reading: 'read', attestations: [attestation()] });

    expect(stated(fixture, 'Built by')).toBe(BUILDER);
    expect(stated(fixture, 'From')).toBe(SOURCE);
    expect(linkNamed(fixture, BUILDER)?.getAttribute('href')).toBe(BUILDER);
    expect(linkNamed(fixture, SOURCE)).toBeUndefined();
  });

  it('says who signed a provenance that verifies, and that verifying is not a repository trusting them', async () => {
    const fixture = await provenanceOf({ reading: 'read', attestations: [attestation()] });

    expect(panel(fixture, 'Provenance')).toContain(
      'Its attestation verifies, signed by ci@acme.example, identity issued by https://token.actions.githubusercontent.com.',
    );
    expect(panel(fixture, 'Provenance')).toContain(
      'Verifying says who signed it, not that a repository trusts them.',
    );
    expect(panel(fixture, 'Provenance')).not.toContain('trusted');
  });

  it('keeps the builder, the source and the reason a provenance does not verify from turning the text around them', async () => {
    const fixture = await provenanceOf({
      reading: 'read',
      attestations: [
        attestation({
          builder: { name: BUILDER },
          verifies: false,
          signedBy: null,
          notVerifiedBecause: 'It is about another artefact.',
        }),
      ],
    });

    const isolated = Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll('[role="tabpanel"] bdi'),
      (element) => element.textContent?.trim(),
    );
    expect(isolated).toEqual([BUILDER, SOURCE, 'It is about another artefact.']);
  });

  it('marks a provenance that does not verify in words, why, and keeps what it states as stated', async () => {
    const fixture = await provenanceOf({
      reading: 'read',
      attestations: [
        attestation({
          builder: { name: BUILDER },
          verifies: false,
          signedBy: null,
          notVerifiedBecause: 'It is about another artefact.',
        }),
      ],
    });

    expect(panel(fixture, 'Provenance')).toContain(
      'Not verified: It is about another artefact. What it states is kept as stated until it verifies.',
    );
    expect(linkNamed(fixture, BUILDER)).toBeUndefined();
  });

  const SIGNATURES = { method: 'GET', href: `/api/artefacts/${DIGEST}/signatures` };
  const IDENTITY = 'ci@acme.example';
  const ISSUER = 'https://token.actions.githubusercontent.com';

  function signature(overrides: object = {}) {
    return {
      digest: `sha256:${'5e4f3a2b'.repeat(8)}`,
      verifies: true,
      signedBy: { identity: IDENTITY, issuer: ISSUER },
      loggedAt: '2026-12-01T08:59:30Z',
      proof: 'inclusion-proof',
      ...overrides,
    };
  }

  async function signaturesOf(answer: object) {
    const fixture = await read({ signatures: SIGNATURES }, [[SIGNATURES.href, answer]]);
    tab(fixture, 'Provenance')?.click();
    await settled(fixture);
    return fixture;
  }

  it('sets signatures in a provenance tab between composition and findings, when they are offered', async () => {
    const fixture = await read({ signatures: SIGNATURES }, [
      [SIGNATURES.href, { reading: 'not-read-yet', signatures: [] }],
    ]);

    expect(
      Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('[role="tab"]'), (each) =>
        each.textContent?.replace(/\s+/g, ' ').trim(),
      ),
    ).toEqual(['Composition', 'Provenance', 'Findings', 'Waivers']);
  });

  it('sets signatures above provenance in the one tab', async () => {
    const fixture = await read({ signatures: SIGNATURES, provenance: PROVENANCE }, [
      [SIGNATURES.href, { reading: 'read', signatures: [] }],
      [PROVENANCE.href, { reading: 'read', attestations: [] }],
    ]);
    tab(fixture, 'Provenance')?.click();
    await settled(fixture);

    const panelHeadings = Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll('[role="tabpanel"] h2'),
      (heading) => heading.textContent?.trim(),
    );
    expect(panelHeadings).toEqual(['Signatures', 'Provenance']);
  });

  it('claims nothing of signatures not read yet', async () => {
    const fixture = await signaturesOf({ reading: 'not-read-yet', signatures: [] });

    expect(panel(fixture, 'Provenance')).toContain(
      'Signatures are not read yet. Nothing is claimed until they are.',
    );
  });

  it('says Vauban does not read signatures for an artefact of this kind', async () => {
    const fixture = await signaturesOf({ reading: 'never-read-for-this-kind', signatures: [] });

    expect(panel(fixture, 'Provenance')).toContain(
      'Vauban does not read signatures for this kind of artefact.',
    );
  });

  it('says no signature is attached when they were read and none was found', async () => {
    const fixture = await signaturesOf({ reading: 'read', signatures: [] });

    expect(panel(fixture, 'Provenance')).toContain('No signature is attached to this digest.');
  });

  it('names who signed a keyless signature that verifies, and when the log took it in with a proof', async () => {
    const fixture = await signaturesOf({ reading: 'read', signatures: [signature()] });

    expect(panel(fixture, 'Provenance')).toContain(
      `Signed by ${IDENTITY}, identity issued by ${ISSUER}.`,
    );
    expect(panel(fixture, 'Provenance')).toContain(
      'Logged 2026-12-01 08:59 UTC, with a proof of inclusion.',
    );
  });

  it('says when the log only promised to include a signature', async () => {
    const fixture = await signaturesOf({
      reading: 'read',
      signatures: [signature({ proof: 'signed-promise' })],
    });

    expect(panel(fixture, 'Provenance')).toContain(
      'Logged 2026-12-01 08:59 UTC; the log only promised to include it.',
    );
  });

  it('names the key that made a signature that verifies, by its algorithm and fingerprint', async () => {
    const fixture = await signaturesOf({
      reading: 'read',
      signatures: [
        signature({
          signedBy: null,
          loggedAt: null,
          proof: null,
          signedWithKey: { algorithm: 'ed25519', fingerprint: 'sha256:921f1ae0' },
        }),
      ],
    });

    expect(panel(fixture, 'Provenance')).toContain('Signed with a key, Ed25519 sha256:921f1ae0.');
  });

  it('marks a signature that does not verify in words, and why', async () => {
    const fixture = await signaturesOf({
      reading: 'read',
      signatures: [
        signature({
          verifies: false,
          signedBy: null,
          loggedAt: null,
          proof: null,
          notVerifiedBecause: 'It is about another artefact.',
        }),
      ],
    });

    expect(panel(fixture, 'Provenance')).toContain('Not verified: It is about another artefact.');
  });

  it('says verifying a signature is not a repository trusting its signer', async () => {
    const fixture = await signaturesOf({ reading: 'read', signatures: [signature()] });

    expect(panel(fixture, 'Provenance')).toContain(
      'Verifying says who signed it, not that a repository trusts them: each repository says so with its verdict.',
    );
    expect(panel(fixture, 'Provenance')).not.toContain('trusted');
  });

  it('names each waiver that covers it, in the repository that granted it, why and until when', async () => {
    const fixture = await read({ waivers: WAIVERS }, [
      [
        WAIVERS.href,
        {
          repositories: [
            {
              repository: 'team/app',
              waivers: [
                {
                  id: '0190c8f0-0000-7000-8000-0000000000a1',
                  advisory: 'CVE-2026-1234',
                  justification: 'Not reachable from the service.',
                  grantedAt: '2026-12-01T09:00:00Z',
                  expiresAt: '2026-12-31T00:00:00Z',
                  scope: { kind: 'artefact', artefact: DIGEST },
                  covers: [],
                },
              ],
            },
          ],
        },
      ],
    ]);

    expect(panel(fixture, 'Waivers')).toMatch(
      /team\/app.*CVE-2026-1234.*Not reachable from the service\..*until 2026-12-31/,
    );
  });

  it('says no waiver covers it when none does', async () => {
    const fixture = await read({ waivers: WAIVERS }, [[WAIVERS.href, { repositories: [] }]]);

    expect(panel(fixture, 'Waivers')).toContain('No waiver covers it.');
  });

  const PREVIEW = {
    method: 'GET',
    href: `/api/artefacts/${DIGEST}/promotion-preview?from=team/app&to=releases/app`,
  };

  async function promotable() {
    return opened(artefact({ placements: [placement('team/app')] }), OK, {
      'team/app': [{ repository: 'releases/app', links: { preview: PREVIEW } }],
    });
  }

  async function previewed(answer: object) {
    const fixture = await promotable();
    button(fixture, 'Preview promotion into releases/app')!.click();
    await settled(fixture);
    server.expectOne({ method: 'GET', url: PREVIEW.href }).flush(answer, OK);
    await settled(fixture);
    return fixture;
  }

  function button(fixture: ComponentFixture<Artefact>, name: string) {
    return Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll<HTMLButtonElement>('button'),
    ).find(
      (candidate) =>
        candidate.getAttribute('aria-label') === name || candidate.textContent?.trim() === name,
    );
  }

  it('names where it could be promoted from each repository holding it', async () => {
    const fixture = await promotable();

    expect(section(fixture, 'promotion')).toMatch(/From team\/app.*releases\/app/);
  });

  /** The regions of the promotion a screen reader listens to, in reading order. */
  function listening(fixture: ComponentFixture<Artefact>) {
    return Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll(
        'vb-artefact-promotion [role="status"]',
      ),
    );
  }

  it('says what a preview foresees in one change to its region, so it is announced once', async () => {
    const fixture = await promotable();
    const [region] = listening(fixture);
    const changes: MutationRecord[] = [];
    const observer = new MutationObserver((records) => changes.push(...records));
    observer.observe(region, { childList: true, subtree: true, characterData: true });

    button(fixture, 'Preview promotion into releases/app')!.click();
    await settled(fixture);
    server
      .expectOne({ method: 'GET', url: PREVIEW.href })
      .flush({ decision: 'promotable', from: 'team/app', to: 'releases/app' }, OK);
    await settled(fixture);
    changes.push(...observer.takeRecords());
    observer.disconnect();

    expect(changes).toHaveLength(1);
  });

  it('says over the page why a promotion could not be previewed', async () => {
    const fixture = await promotable();
    button(fixture, 'Preview promotion into releases/app')!.click();
    await settled(fixture);
    server
      .expectOne({ method: 'GET', url: PREVIEW.href })
      .flush(
        { type: 'about:blank', detail: 'The verdict is not known yet.', status: 409 },
        { status: 409, statusText: 'Conflict' },
      );
    await settled(fixture);

    expect(toasted()).toEqual([
      'error: Could not preview the promotion into releases/app. The verdict is not known yet.',
    ]);
  });

  it('says what a preview foresees where a screen reader was already listening', async () => {
    const fixture = await promotable();
    const regions = listening(fixture);
    expect(regions.map((region) => region.textContent?.trim())).toEqual(['']);

    button(fixture, 'Preview promotion into releases/app')!.click();
    await settled(fixture);
    server
      .expectOne({ method: 'GET', url: PREVIEW.href })
      .flush({ decision: 'promotable', from: 'team/app', to: 'releases/app' }, OK);
    await settled(fixture);

    expect(regions.map((region) => region.textContent?.trim())).toEqual([
      'Promotion into releases/app would be allowed by policy now.',
    ]);
  });

  it('says a promotion policy would allow now', async () => {
    const fixture = await previewed({
      decision: 'promotable',
      from: 'team/app',
      to: 'releases/app',
    });

    expect(section(fixture, 'promotion')).toContain(
      'Promotion into releases/app would be allowed by policy now.',
    );
  });

  it('says a promotion would be refused, and the refusal it would produce', async () => {
    const fixture = await previewed({
      decision: 'refused',
      from: 'team/app',
      to: 'releases/app',
      refusal: {
        rule: 'no-critical',
        ruleAuthor: '01a263f8-4343-7407-b44e-3b6f6a39c127',
        ruleAuthorName: 'bob',
        ruleModifiedAt: '2026-12-01T09:00:00Z',
        advisory: 'CVE-2026-1234',
        component: 'pkg:deb/debian/openssl@3.0.9-1',
      },
    });

    expect(section(fixture, 'promotion')).toMatch(
      /Promotion into releases\/app would be refused by rule no-critical, set by bob on 2026-12-01.*CVE-2026-1234.*openssl@3\.0\.9-1/,
    );
  });

  it('says a removed principal set the rule a promotion would be refused by, never their id', async () => {
    const fixture = await previewed({
      decision: 'refused',
      from: 'team/app',
      to: 'releases/app',
      refusal: {
        rule: 'no-critical',
        ruleAuthor: '01a263f8-4343-7407-b44e-3b6f6a39c127',
        ruleModifiedAt: '2026-12-01T09:00:00Z',
      },
    });

    expect(section(fixture, 'promotion')).toContain(
      'Promotion into releases/app would be refused by rule no-critical, set by a removed principal on 2026-12-01.',
    );
  });

  it('says a promotion would be refused when the artefact cannot be judged, and why', async () => {
    const fixture = await previewed({
      decision: 'refused',
      from: 'team/app',
      to: 'releases/app',
      unevaluable: 'composition-unknown',
    });

    expect(section(fixture, 'promotion')).toContain(
      'Promotion into releases/app would be refused: its composition is unknown.',
    );
  });

  it('says which image of a multi-arch image a promotion would be refused for', async () => {
    const fixture = await previewed({
      decision: 'refused',
      from: 'team/app',
      to: 'releases/app',
      unevaluable: 'composition-not-recorded',
      image: { digest: 'sha256:0d5f', platform: 'linux/arm64' },
    });

    expect(section(fixture, 'promotion')).toContain(
      'Promotion into releases/app would be refused: its composition is not recorded yet. It concerns its linux/arm64 image.',
    );
  });

  it('names by its digest what a multi-arch image lists that is not an image', async () => {
    const fixture = await previewed({
      decision: 'refused',
      from: 'team/app',
      to: 'releases/app',
      unevaluable: 'lists-what-is-no-image',
      image: { digest: 'sha256:4f2a91c4e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0' },
    });

    expect(section(fixture, 'promotion')).toContain(
      'would be refused: it lists something that is not an image. It is sha256:4f2a91c4e7b1.',
    );
  });

  it('names by its digest what a multi-arch image lists that is too large to be read', async () => {
    const fixture = await previewed({
      decision: 'refused',
      from: 'team/app',
      to: 'releases/app',
      unevaluable: 'lists-what-is-too-large',
      image: {
        platform: 'unknown/unknown',
        digest: 'sha256:4f2a91c4e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0',
      },
    });

    expect(section(fixture, 'promotion')).toContain(
      'would be refused: it lists something too large to be read. It is sha256:4f2a91c4e7b1.',
    );
  });

  it('names by its digest an attestation too large to be read, and says how large one may be', async () => {
    const fixture = await previewed({
      decision: 'refused',
      from: 'team/app',
      to: 'releases/app',
      unevaluable: 'attestation-too-large',
      image: {
        platform: 'unknown/unknown',
        digest: 'sha256:4f2a91c4e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0',
      },
      readAtMost: 256 * 1024 ** 2,
    });

    expect(section(fixture, 'promotion')).toContain(
      'would be refused: it lists an attestation too large to be read. It is sha256:4f2a91c4e7b1; one attestation may be at most 256 MiB.',
    );
  });

  it('says how large attestations too large to be read together may be', async () => {
    const fixture = await previewed({
      decision: 'refused',
      from: 'team/app',
      to: 'releases/app',
      unevaluable: 'attestations-too-large',
      readAtMost: 1024 ** 3,
    });

    expect(section(fixture, 'promotion')).toContain(
      'would be refused: its attestations are too large to be read together. Together they may be at most 1 GiB.',
    );
  });

  it('names by its digest an image listed without a platform, whole in its title', async () => {
    const fixture = await previewed({
      decision: 'refused',
      from: 'team/app',
      to: 'releases/app',
      unevaluable: 'composition-not-recorded',
      image: { digest: 'sha256:4f2a91c4e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0' },
    });

    expect(section(fixture, 'promotion')).toContain(
      'would be refused: its composition is not recorded yet. It concerns the image sha256:4f2a91c4e7b1 it lists.',
    );
    expect(
      document.querySelector(
        '[title="sha256:4f2a91c4e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0"]',
      ),
    ).not.toBeNull();
  });

  it('says every image a promotion would be refused for as its repository does not hold it', async () => {
    const fixture = await previewed({
      decision: 'refused',
      from: 'team/app',
      to: 'releases/app',
      unevaluable: 'lists-what-is-not-held',
      missing: [
        {
          digest: 'sha256:4f2a91c4e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0',
          platform: 'linux/arm64',
        },
        { digest: 'sha256:4f2a91c4e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0' },
      ],
    });

    expect(section(fixture, 'promotion')).toContain(
      'would be refused: it lists images that team/app does not hold. Missing: linux/arm64, sha256:4f2a91c4e7b1.',
    );
  });

  it('says the one image a promotion would be refused for as its repository does not hold it', async () => {
    const fixture = await previewed({
      decision: 'refused',
      from: 'team/app',
      to: 'releases/app',
      unevaluable: 'lists-what-is-not-held',
      missing: [
        {
          digest: 'sha256:4f2a91c4e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0',
          platform: 'linux/arm64',
        },
      ],
    });

    expect(section(fixture, 'promotion')).toContain(
      'would be refused: it lists an image that team/app does not hold. Missing: linux/arm64.',
    );
  });

  it('says nowhere may be promoted into when the server explains nothing', async () => {
    const fixture = await opened(artefact({ placements: [placement('team/app')] }));

    expect(section(fixture, 'promotion')).toContain(
      'Nowhere you may promote into. A promotion goes into a repository declared immutable, on which you have the right to promote.',
    );
  });

  it('says what a repository needs to be promoted into, as the server explains it', async () => {
    const explanation =
      'Only a repository declared immutable can be promoted into. None of the other repositories you have the right to promote into is declared immutable.';

    const fixture = await opened(
      artefact({ placements: [placement('team/app')] }),
      OK,
      {},
      { 'team/app': explanation },
    );

    expect(section(fixture, 'promotion')).toContain(explanation);
  });

  it('offers no promotion while the server offers none', async () => {
    const fixture = await promotable();

    expect(button(fixture, 'Promote')).toBeUndefined();
  });

  const PROMOTE = {
    method: 'POST',
    href: '/api/promotions',
    prefill: { source: 'team/app', target: 'releases/app', digest: DIGEST },
  };
  const FORBIDDEN = { status: 403, statusText: 'Forbidden' };
  const CONFLICT = { status: 409, statusText: 'Conflict' };

  async function offeredPromotion() {
    return opened(artefact({ placements: [placement('team/app')] }), OK, {
      'team/app': [{ repository: 'releases/app', links: { preview: PREVIEW, promote: PROMOTE } }],
    });
  }

  function anywhere(name: string) {
    return Array.from(document.querySelectorAll<HTMLButtonElement>('button')).find(
      (candidate) =>
        candidate.getAttribute('aria-label') === name || candidate.textContent?.trim() === name,
    );
  }

  function typeTag(tag: string) {
    const labelled = Array.from(document.querySelectorAll('label')).find(
      (candidate) => candidate.textContent?.trim() === 'Tag in releases/app',
    );
    const field = document.getElementById(labelled!.htmlFor) as HTMLInputElement;
    field.value = tag;
    field.dispatchEvent(new Event('input'));
  }

  async function promoted(fixture: ComponentFixture<Artefact>, tag: string) {
    anywhere('Promote into releases/app')!.click();
    await settled(fixture);
    typeTag(tag);
    await settled(fixture);
    anywhere('Promote')!.click();
    await settled(fixture);
    return server.expectOne({ method: 'POST', url: PROMOTE.href });
  }

  /** Opens another artefact in place of the one shown, held and promotable in the same places. */
  async function anotherOpened(fixture: ComponentFixture<Artefact>) {
    fixture.componentRef.setInput('digest', OTHER);
    fixture.detectChanges();
    server
      .expectOne({ method: 'GET', url: `/api/artefacts/${encodeURIComponent(OTHER)}` })
      .flush(artefact({ digest: OTHER, placements: [placement('team/app')] }));
    await settled(fixture);
    server
      .expectOne((asked) => asked.url.includes('/promotion-targets'))
      .flush({
        targets: [{ repository: 'releases/app', links: { preview: PREVIEW, promote: PROMOTE } }],
      });
    await settled(fixture);
  }

  it('asks no more for a preview once another artefact is opened', async () => {
    const fixture = await promotable();
    button(fixture, 'Preview promotion into releases/app')!.click();
    await settled(fixture);
    const late = server.expectOne({ method: 'GET', url: PREVIEW.href });

    await anotherOpened(fixture);

    expect(late.cancelled).toBe(true);
    expect(document.querySelector('[role="alert"]')).toBeNull();
  });

  it('does not say another artefact was promoted when the promotion ends after it is opened', async () => {
    const fixture = await offeredPromotion();
    const late = await promoted(fixture, '1.4.2');

    await anotherOpened(fixture);
    expect(late.cancelled).toBe(false);
    late.flush(
      { links: { manifest: { method: 'GET', href: '/v2/releases/app/manifests/x' } } },
      { status: 201, statusText: 'Created' },
    );
    await settled(fixture);

    expect(section(fixture, 'promotion')).not.toContain('Promoted');
  });

  it('asks where it could be promoted from nowhere the server offers no promotion', async () => {
    const fixture = await opened(artefact({ placements: [placement('npm/team', { links: {} })] }));

    expect(section(fixture, 'promotion')).not.toContain('npm/team');
  });

  it('offers a promotion where the server offers one', async () => {
    const fixture = await offeredPromotion();

    expect(button(fixture, 'Promote into releases/app')).toBeDefined();
  });

  it('promotes once the tag is given and the promotion confirmed, and says so', async () => {
    const fixture = await offeredPromotion();

    const asked = await promoted(fixture, '1.4.2');
    expect(asked.request.body).toEqual({ ...PROMOTE.prefill, tag: '1.4.2' });
    asked.flush(
      { links: { manifest: { method: 'GET', href: '/v2/releases/app/manifests/x' } } },
      {
        status: 201,
        statusText: 'Created',
      },
    );
    await settled(fixture);

    expect(toasted()).toEqual(['success: Promoted into releases/app as 1.4.2.']);
  });

  it('promotes once while it waits, and says so on its button, never on another artefact’s', async () => {
    const fixture = await offeredPromotion();
    const late = await promoted(fixture, '1.4.2');

    pressWhileBusy(anywhere('Promote'));
    await settled(fixture);
    await anotherOpened(fixture);
    anywhere('Promote into releases/app')!.click();
    await settled(fixture);

    expect(anywhere('Promote')!.hasAttribute('aria-busy')).toBe(false);
    late.flush(null, { status: 502, statusText: 'Bad Gateway' });
    await settled(fixture);
  });

  it('previews a promotion once while it waits, and says so on its button', async () => {
    const fixture = await promotable();
    const preview = 'Preview promotion into releases/app';

    button(fixture, preview)!.click();
    await settled(fixture);
    pressWhileBusy(button(fixture, preview));
    server
      .expectOne({ method: 'GET', url: PREVIEW.href })
      .flush(null, { status: 502, statusText: 'Bad Gateway' });
    await settled(fixture);

    expect(button(fixture, preview)!.hasAttribute('aria-busy')).toBe(false);
  });

  it('says why policy refused a promotion, and leads to the refusal', async () => {
    const fixture = await offeredPromotion();

    const asked = await promoted(fixture, '1.4.2');
    asked.flush(
      {
        type: 'urn:vauban:problem:promotion-refused',
        detail: 'Policy refuses this artefact for the target repository.',
        status: 403,
        reference: 'dn_0190',
        rule: 'no-critical',
        ruleAuthor: '01a263f8-4343-7407-b44e-3b6f6a39c127',
        ruleAuthorName: 'bob',
        ruleModifiedAt: '2026-12-01T09:00:00Z',
        advisory: 'CVE-2026-1234',
        links: { denial: { method: 'GET', href: '/api/denials/dn_0190' } },
      },
      FORBIDDEN,
    );
    await settled(fixture);

    const text = (document.body.textContent ?? '').replace(/\s+/g, ' ');
    expect(text).toContain('Policy refuses this artefact for the target repository.');
    const denial = Array.from(document.querySelectorAll('a')).find((link) =>
      link.getAttribute('href')?.endsWith('/denials/dn_0190'),
    );
    expect(denial).toBeDefined();
  });

  it('says which image of a multi-arch image a promotion was refused for', async () => {
    const fixture = await offeredPromotion();

    const asked = await promoted(fixture, '1.4.2');
    asked.flush(
      {
        type: 'urn:vauban:problem:promotion-unevaluable',
        detail: 'The artefact cannot be judged yet, so it is not promoted.',
        status: 403,
        reason: 'composition-not-recorded',
        image: { digest: 'sha256:0d5f', platform: 'linux/arm64' },
      },
      FORBIDDEN,
    );
    await settled(fixture);

    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      'It concerns its linux/arm64 image.',
    );
  });

  it('says which images are still being fetched when a promotion has to wait for them', async () => {
    const fixture = await offeredPromotion();

    const asked = await promoted(fixture, '1.4.2');
    asked.flush(
      {
        type: 'urn:vauban:problem:promotion-fetching',
        detail: 'Images it lists are being fetched from the upstream, so it is not promoted yet.',
        status: 503,
        reason: 'being-fetched',
        missing: [{ digest: 'sha256:0d5f', platform: 'linux/arm64' }],
      },
      { status: 503, statusText: 'Service Unavailable' },
    );
    await settled(fixture);

    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      'Missing: linux/arm64.',
    );
  });

  it('names an attestation too large for a promotion, and says how large one may be', async () => {
    const fixture = await offeredPromotion();

    const asked = await promoted(fixture, '1.4.2');
    asked.flush(
      {
        type: 'urn:vauban:problem:promotion-unevaluable',
        detail: 'An attestation it lists is too large to be read, so it is not promoted.',
        status: 403,
        reason: 'attestation-too-large',
        image: {
          digest: 'sha256:4f2a91c4e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0',
          platform: 'unknown/unknown',
        },
        readAtMost: 256 * 1024 ** 2,
      },
      FORBIDDEN,
    );
    await settled(fixture);

    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      'It is sha256:4f2a91c4e7b1; one attestation may be at most 256 MiB.',
    );
  });

  it('says how large attestations too large together for a promotion may be', async () => {
    const fixture = await offeredPromotion();

    const asked = await promoted(fixture, '1.4.2');
    asked.flush(
      {
        type: 'urn:vauban:problem:promotion-unevaluable',
        detail: 'Its attestations are too large to be read together, so it is not promoted.',
        status: 403,
        reason: 'attestations-too-large',
        readAtMost: 1024 ** 3,
      },
      FORBIDDEN,
    );
    await settled(fixture);

    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      'Together they may be at most 1 GiB.',
    );
  });

  it('says why a promotion could not be made when the target refuses it', async () => {
    const fixture = await offeredPromotion();

    const asked = await promoted(fixture, '1.4.2');
    asked.flush(
      {
        type: 'urn:vauban:problem:tag-immutable',
        detail: 'The target is immutable and holds this tag on another artefact.',
        status: 409,
      },
      CONFLICT,
    );
    await settled(fixture);

    expect(document.body.textContent).toContain(
      'The target is immutable and holds this tag on another artefact.',
    );
  });

  function refusalFact(term: string) {
    return Array.from(document.querySelectorAll('[role="alert"] dt'))
      .find((candidate) => candidate.textContent?.trim() === term)
      ?.nextElementSibling?.textContent?.replace(/\s+/g, ' ')
      .trim();
  }

  it('shows a refused promotion with the refusal’s own fields, as the denial page does', async () => {
    const fixture = await offeredPromotion();

    const asked = await promoted(fixture, '1.4.2');
    asked.flush(
      {
        type: 'urn:vauban:problem:promotion-refused',
        detail: 'Policy refuses this artefact for the target repository.',
        status: 403,
        reference: 'dn_0190',
        rule: 'no-critical',
        ruleAuthor: '01a263f8-4343-7407-b44e-3b6f6a39c127',
        ruleAuthorName: 'bob',
        ruleModifiedAt: '2026-12-01T09:00:00Z',
        advisory: 'CVE-2026-1234',
        component: 'pkg:deb/debian/openssl@3.0.9-1',
        path: 'var/lib/dpkg/status',
        links: { denial: { method: 'GET', href: '/api/denials/dn_0190' } },
      },
      FORBIDDEN,
    );
    await settled(fixture);

    expect([
      refusalFact('Rule'),
      refusalFact('Advisory'),
      refusalFact('Component'),
      refusalFact('Found at'),
    ]).toEqual([
      'no-critical, set by bob on 2026-12-01 09:00 UTC',
      'CVE-2026-1234',
      'pkg:deb/debian/openssl@3.0.9-1',
      'var/lib/dpkg/status',
    ]);
  });

  it('says it cannot be read for now when the home cannot be read', async () => {
    const unreading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush(null, { status: 502, statusText: 'Bad Gateway' });
    await unreading;
    const fixture = TestBed.createComponent(Artefact);
    fixture.componentRef.setInput('digest', DIGEST);
    fixture.detectChanges();
    await settled(fixture);

    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      'The artefact cannot be read for now. Try again in a moment.',
    );
  });
});

describe('Artefact, inside the frame', () => {
  const FINDINGS = { method: 'GET', href: `${READ}/findings` };

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        provideRouter([]),
        {
          provide: FrameState,
          useValue: { view: signal({ mode: 'standalone', advisorySet: 42 }) },
        },
      ],
    });
    const loading = TestBed.inject(ApiHome).load();
    TestBed.inject(HttpTestingController)
      .expectOne('/api')
      .flush({ affordances: { artefact: TEMPLATE } });
    await loading;
  });

  it('names the advisory set no known advisory affects it as of', async () => {
    const server = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(Artefact);
    fixture.componentRef.setInput('digest', DIGEST);
    fixture.detectChanges();
    server.expectOne({ method: 'GET', url: READ }).flush(
      artefact({
        placements: [],
        links: { self: { method: 'GET', href: READ }, findings: FINDINGS },
      }),
    );
    await new Promise((answered) => setTimeout(answered));
    server.expectOne({ method: 'GET', url: FINDINGS.href }).flush({ findings: [] });
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();

    expect((fixture.nativeElement as HTMLElement).textContent?.replace(/\s+/g, ' ')).toContain(
      'No known advisory affects it, as of advisory set 42.',
    );
    server.verify();
  });
});
