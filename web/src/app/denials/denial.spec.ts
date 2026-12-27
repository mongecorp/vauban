import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { Clipboard } from '@angular/cdk/clipboard';
import { ApiHome } from '@core/api-home/api-home';
import { Denial } from './denial';

const TEMPLATE = { method: 'GET', href: '/api/denials/{reference}' };
const REFERENCE = 'dn_0190f3a2b7c84d1e9f00a1b2c3d4e5f6';
const ARTEFACT = 'sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e';
const OPENSSL = 'pkg:deb/debian/openssl@3.0.9-1';
const WAIVE = {
  method: 'POST',
  href: '/api/waivers',
  latestExpiry: '2099-03-24',
  prefill: {
    advisory: 'CVE-2026-1234',
    repository: 'team-a/api',
    scope: { kind: 'finding', artefact: ARTEFACT, component: OPENSSL },
  },
};

const CONSEQUENCE = { method: 'POST', href: '/api/waiver-consequences' };

const COVERS = [{ record: 'GHSA-2026-aaaa-bbbb', alsoKnownAs: ['CVE-2026-9999'] }];

function denial(overrides: object = {}) {
  return {
    reference: REFERENCE,
    kind: 'finding',
    rule: 'no-critical',
    ruleAuthor: '01a263f8-4343-7407-b44e-3b6f6a39c127',
    ruleAuthorName: 'bob',
    ruleModifiedAt: '2026-12-01T09:00:00Z',
    advisory: 'CVE-2026-1234',
    severity: 'critical',
    isSeverityStated: true,
    isVersionCompared: true,
    component: OPENSSL,
    path: '/var/lib/dpkg/status',
    fixedVersion: '3.0.13-1',
    artefact: ARTEFACT,
    repository: 'team-a/api',
    advisorySet: 42,
    standing: { state: 'stands', current: { verdict: 'non-compliant', advisorySet: 42 } },
    waivable: true,
    links: { self: { method: 'GET', href: `/api/denials/${REFERENCE}` }, waive: null },
    ...overrides,
  };
}

const OK = { status: 200, statusText: 'OK' };

describe('Denial', () => {
  let server: HttpTestingController;

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances: { denial: TEMPLATE } });
    await loading;
  });

  afterEach(() => server.verify());

  async function settled(fixture: ComponentFixture<Denial>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  async function opened(answer: object = denial()) {
    const fixture = TestBed.createComponent(Denial);
    fixture.componentRef.setInput('reference', REFERENCE);
    fixture.detectChanges();
    server.expectOne({ method: 'GET', url: `/api/denials/${REFERENCE}` }).flush(answer, OK);
    await settled(fixture);
    return fixture;
  }

  function page(fixture: ComponentFixture<Denial>): string {
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
  }

  function fact(fixture: ComponentFixture<Denial>, term: string) {
    return Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('dt'))
      .find((candidate) => candidate.textContent?.trim() === term)
      ?.nextElementSibling?.textContent?.trim();
  }

  it('reads the denial at the address the home’s template gives for its reference', async () => {
    const fixture = await opened();

    expect(page(fixture)).toContain(REFERENCE);
  });

  function region(fixture: ComponentFixture<Denial>, name: string): string {
    const heading = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('h2')).find(
      (candidate) => candidate.textContent?.trim() === name,
    );
    return (heading?.parentElement?.textContent ?? '').replace(/\s+/g, ' ');
  }

  function button(fixture: ComponentFixture<Denial>, name: string) {
    return Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('button')).find(
      (candidate) => candidate.textContent?.trim() === name,
    );
  }

  function waiverRoute(fixture: ComponentFixture<Denial>) {
    return (fixture.nativeElement as HTMLElement).querySelector('details');
  }

  it('says why: the rule, the finding, where, the artefact, the repository and the advisory set', async () => {
    const fixture = await opened();

    expect(fact(fixture, 'Rule')).toBe('no-critical');
    expect(fact(fixture, 'Finding')).toBe('CVE-2026-1234 (Critical)');
    expect(fact(fixture, 'In')).toBe(OPENSSL);
    expect(fact(fixture, 'Artefact')).toBe('sha256:4f2a9c0e7b1d');
    expect(fact(fixture, 'Repository')).toBe('team-a/api');
    expect(fact(fixture, 'Judged against')).toBe('advisory set 42');
  });

  it('says its composition was supplied as an SBOM, and who signed it', async () => {
    const fixture = await opened(
      denial({
        supplied: {
          isJudgedOn: true,
          sbom: 'sha256:5b0e3c1d',
          signedBy: {
            identity: 'release@acme.example',
            issuer: 'https://token.actions.githubusercontent.com',
          },
          components: 214,
          uncompared: 3,
        },
      }),
    );

    expect(fact(fixture, 'Composition')).toBe(
      'Supplied as an SBOM, signed by release@acme.example, identity issued by https://token.actions.githubusercontent.com',
    );
  });

  it('says its composition was supplied as an SBOM signed with a key, naming the key', async () => {
    const fixture = await opened(
      denial({
        supplied: {
          isJudgedOn: true,
          sbom: 'sha256:5b0e3c1d',
          signedBy: { fingerprint: 'sha256:921f1ae0' },
          components: 214,
          uncompared: 3,
        },
      }),
    );

    expect(fact(fixture, 'Composition')).toBe(
      'Supplied as an SBOM, signed with a key, sha256:921f1ae0',
    );
  });

  it('names no supplied composition for a refusal its licence rules kept from being judged on one', async () => {
    const fixture = await opened(
      denial({
        supplied: {
          isJudgedOn: false,
          sbom: 'sha256:5b0e3c1d',
          signedBy: { fingerprint: 'sha256:921f1ae0' },
          components: 214,
          uncompared: 3,
        },
      }),
    );

    expect(fact(fixture, 'Composition')).toBeUndefined();
  });

  it('names no composition for a refusal judged on what Vauban read itself', async () => {
    const fixture = await opened();

    expect(fact(fixture, 'Composition')).toBeUndefined();
  });

  it('says a finding whose source states no severity is counted as critical', async () => {
    const fixture = await opened(denial({ isSeverityStated: false }));

    expect(fact(fixture, 'Finding')).toBe(
      'CVE-2026-1234 (no severity stated; counted as critical)',
    );
  });

  it('says the CVSS base score after a severity counted as critical', async () => {
    const fixture = await opened(denial({ isSeverityStated: false, score: 9.8 }));

    expect(fact(fixture, 'Finding')).toBe(
      'CVE-2026-1234 (no severity stated; counted as critical; CVSS base score 9.8)',
    );
  });

  it('says a score rule counted a finding whose source states no CVSS base score as 10.0', async () => {
    const fixture = await opened(denial({ isScoreStated: false }));

    expect(fact(fixture, 'Finding')).toBe(
      'CVE-2026-1234 (Critical, no CVSS base score stated; counted as 10.0)',
    );
  });

  it('says a score rule counted as 10.0 a finding that states neither a severity nor a score', async () => {
    const fixture = await opened(denial({ severity: null, isScoreStated: false }));

    expect(fact(fixture, 'Finding')).toBe(
      'CVE-2026-1234 (no CVSS base score stated; counted as 10.0)',
    );
  });

  it('claims neither for a finding kept before it said whether its severity was stated', async () => {
    const fixture = await opened(denial({ isSeverityStated: undefined }));

    expect(fact(fixture, 'Finding')).toBe('CVE-2026-1234 (Critical)');
  });

  it('says the version could not be compared, and promises no upgrade clears the refusal', async () => {
    const fixture = await opened(denial({ isVersionCompared: false }));

    expect(region(fixture, 'Why')).toContain(
      `The version of ${OPENSSL} could not be compared with CVE-2026-1234, so it may be affected.`,
    );
    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain('That version fixes CVE-2026-1234.');
    expect(remedy).not.toContain('upgrading clears this refusal');
  });

  it('says nothing of comparing where the version was compared', async () => {
    const fixture = await opened(denial());

    expect(region(fixture, 'Why')).not.toContain('could not be compared');
    expect(region(fixture, 'What you can do')).toContain('upgrading clears this refusal');
  });

  it('claims neither for a denial kept before it said whether the version was compared', async () => {
    const fixture = await opened(denial({ isVersionCompared: undefined }));

    expect(region(fixture, 'Why')).not.toContain('could not be compared');
    expect(region(fixture, 'What you can do')).toContain('upgrading clears this refusal');
  });

  it('says the CVSS base score of the advisory beside its severity', async () => {
    const fixture = await opened(denial({ score: 9.8 }));

    expect(fact(fixture, 'Finding')).toBe('CVE-2026-1234 (Critical, CVSS base score 9.8)');
  });

  it('says the CVSS base score of an advisory that states no severity', async () => {
    const fixture = await opened(denial({ severity: null, score: 10 }));

    expect(fact(fixture, 'Finding')).toBe('CVE-2026-1234 (CVSS base score 10.0)');
  });

  it('says a removed principal set the rule when no name answers for its author, never their id', async () => {
    const fixture = await opened(denial({ ruleAuthorName: undefined }));

    expect(region(fixture, 'Who set this rule')).toContain(
      'a removed principal, last changed 2026-12-01 09:00 UTC',
    );
    expect(region(fixture, 'Who set this rule')).not.toContain(
      '01a263f8-4343-7407-b44e-3b6f6a39c127',
    );
  });

  it('says the built-in policy set a rule as written, not as a removed principal', async () => {
    const fixture = await opened(denial({ ruleAuthor: 'vauban', ruleAuthorName: 'vauban' }));

    expect(region(fixture, 'Who set this rule')).toContain(
      'vauban, last changed 2026-12-01 09:00 UTC',
    );
  });

  it('says who set the rule, and when they last changed it', async () => {
    const fixture = await opened();

    expect(region(fixture, 'Who set this rule')).toContain(
      'bob, last changed 2026-12-01 09:00 UTC',
    );
  });

  it('leads with what can be done: the upgrade that clears the refusal, and where the component was found', async () => {
    const fixture = await opened();

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain(`Upgrade ${OPENSSL} to 3.0.13-1`);
    expect(remedy).toContain(
      'That version fixes CVE-2026-1234, and upgrading clears this refusal.',
    );
    expect(remedy).toContain('Found at /var/lib/dpkg/status');
    const headings = Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll('h2'),
      (h) => h.textContent?.trim(),
    );
    expect(headings).toEqual(['What you can do', 'Why', 'Who set this rule']);
  });

  it('copies where the component was found, and says so', async () => {
    const fixture = await opened();
    const copy = vi.spyOn(TestBed.inject(Clipboard), 'copy').mockReturnValue(true);

    button(fixture, 'Copy the path')?.click();
    await settled(fixture);

    expect(copy).toHaveBeenCalledWith('/var/lib/dpkg/status');
    expect(page(fixture)).toContain('Copied the path.');
  });

  it('names a digest it copies as a digest', async () => {
    const fixture = await opened(denial({ path: ARTEFACT }));
    const copy = vi.spyOn(TestBed.inject(Clipboard), 'copy').mockReturnValue(true);

    button(fixture, 'Copy the digest')?.click();
    await settled(fixture);

    expect(copy).toHaveBeenCalledWith(ARTEFACT);
    expect(page(fixture)).toContain('Copied the digest.');
  });

  it('names a path inside a file found by its digest as a path', async () => {
    const fixture = await opened(denial({ path: `${ARTEFACT}!/BOOT-INF/lib/core.jar` }));

    expect(button(fixture, 'Copy the path')).toBeDefined();
  });

  it('says no fixed version is known and moves the waiver route up, open, to ask for a waiver', async () => {
    const fixture = await opened(denial({ fixedVersion: null }));

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain(`No fixed version of ${OPENSSL} is known yet.`);
    expect(remedy).toContain('Upgrading cannot clear this refusal for now. A waiver can.');
    const route = waiverRoute(fixture);
    expect(route?.open).toBe(true);
    expect(route?.querySelector('summary')?.textContent?.trim()).toBe('Ask for a waiver');
    const why = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('h2')).find(
      (heading) => heading.textContent?.trim() === 'Why',
    );
    expect(route!.compareDocumentPosition(why!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('keeps the waiver route last and closed while an upgrade clears the refusal', async () => {
    const fixture = await opened();

    const route = waiverRoute(fixture);
    expect(route?.open).toBe(false);
    expect(route?.querySelector('summary')?.textContent?.trim()).toBe('If you cannot upgrade');
  });

  it('offers no waiver route for a refusal no waiver can clear', async () => {
    const fixture = await opened(
      denial({
        rule: 'known-composition',
        kind: 'composition',
        advisory: null,
        severity: null,
        component: null,
        path: null,
        fixedVersion: null,
        waivable: false,
      }),
    );

    expect(waiverRoute(fixture)).toBeNull();
  });

  it('leads a refusal no waiver can clear to rebuilding or to whoever may set its policy', async () => {
    const fixture = await opened(
      denial({
        rule: 'known-composition',
        kind: 'composition',
        advisory: null,
        severity: null,
        component: null,
        path: null,
        fixedVersion: null,
        waivable: false,
      }),
    );

    const text = (fixture.nativeElement as HTMLElement).textContent;
    expect(text).toContain(
      'Rebuilding on a base image whose package database Vauban can read clears it.',
    );
    expect(text).toContain('Or whoever may set the policy of team-a/api can change it.');
  });

  it('leads from the artefact to its page', async () => {
    const fixture = await opened();

    const link = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('a')).find(
      (anchor) => anchor.textContent?.trim() === 'sha256:4f2a9c0e7b1d',
    );
    expect(link?.getAttribute('href')).toBe(`/supply/artefacts/${ARTEFACT}`);
  });

  it('explains a refusal without an advisory as a composition it could not read, not a vulnerability', async () => {
    const fixture = await opened(
      denial({
        rule: 'known-composition',
        kind: 'composition',
        advisory: null,
        severity: null,
        component: null,
        path: null,
        fixedVersion: null,
      }),
    );

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain('Its composition could not be read in full.');
    expect(remedy).toContain('That is not a known vulnerability.');
    const link = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('a')).find(
      (anchor) => anchor.textContent?.trim() === 'What could not be read',
    );
    expect(link?.getAttribute('href')).toBe(`/supply/artefacts/${ARTEFACT}`);
  });

  function signatureDenial(overrides: object = {}) {
    return denial({
      rule: 'signed-only',
      kind: 'signature',
      advisory: null,
      severity: null,
      component: null,
      path: null,
      fixedVersion: null,
      waivable: false,
      repository: 'team-a/api',
      trustDeclaredBy: 'released/api',
      signature: 'unsigned',
      links: {
        self: { method: 'GET', href: `/api/denials/${REFERENCE}` },
        trust: { method: 'GET', href: '/api/repository-trust/released/api' },
      },
      ...overrides,
    });
  }

  it('explains an unsigned artefact by the trust of the repository that declared it, and signing it where that is allowed', async () => {
    const fixture = await opened(signatureDenial());

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain('It is unsigned.');
    expect(remedy).toContain(
      'released/api serves only what a signer it trusts has signed. That is not a known vulnerability.',
    );
    expect(remedy).toContain(
      'Signing reads the image first, so it cannot be signed here: sign it with an identity or a key released/api trusts in a repository that does not require a signature, then promote it to team-a/api. Its signatures go with it.',
    );
    expect(remedy).not.toContain('pushing the signature');
    expect(remedy).not.toContain('composition');
  });

  it('names the untrusted signer with the issuer that vouched for it', async () => {
    const fixture = await opened(
      signatureDenial({
        signature: 'signed-by-untrusted',
        signedBy: 'https://github.com/acme/api/.github/workflows/release.yml@refs/heads/main',
        signedByIssuer: 'https://token.actions.githubusercontent.com',
      }),
    );

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain(
      'It is signed only by https://github.com/acme/api/.github/workflows/release.yml@refs/heads/main, identity issued by https://token.actions.githubusercontent.com, a signer released/api does not trust.',
    );
    expect(remedy).toContain(
      'That is not a known vulnerability. released/api’s trust policy naming this signer clears it.',
    );
    expect(remedy).toContain(
      'Signing reads the image first, so it cannot be signed again here: sign it with an identity or a key released/api trusts in a repository that does not require a signature, then promote it to team-a/api. Its signatures go with it.',
    );
  });

  it('names the untrusted signer alone for a refusal kept without its issuer', async () => {
    const fixture = await opened(
      signatureDenial({ signature: 'signed-by-untrusted', signedBy: 'release@acme.example' }),
    );

    expect(region(fixture, 'What you can do')).toContain(
      'It is signed only by release@acme.example, a signer released/api does not trust.',
    );
  });

  it('names the repository that refused as the trusting one for a denial kept without it', async () => {
    const fixture = await opened(signatureDenial({ trustDeclaredBy: null }));

    expect(region(fixture, 'What you can do')).toContain(
      'team-a/api serves only what a signer it trusts has signed.',
    );
  });

  it('names both the repository that refused and the one whose trust judged, when they differ', async () => {
    const fixture = await opened(signatureDenial());

    expect(fact(fixture, 'Repository')).toBe('team-a/api');
    expect(fact(fixture, 'Trust declared by')).toBe('released/api');
  });

  it('says nothing more of the trust when the repository that refused declared it', async () => {
    const fixture = await opened(signatureDenial({ trustDeclaredBy: 'team-a/api' }));

    expect(fact(fixture, 'Trust declared by')).toBeUndefined();
  });

  it('keeps the untrusted signer’s identity and issuer from turning the sentence around them', async () => {
    const fixture = await opened(
      signatureDenial({
        signature: 'signed-by-untrusted',
        signedBy: 'release@acme.example',
        signedByIssuer: 'https://accounts.google.com',
      }),
    );

    const isolated = Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll('bdi'),
      (element) => element.textContent,
    );
    expect(isolated).toEqual(['release@acme.example', 'https://accounts.google.com']);
  });

  it('says the registry it comes from could not be asked for its signatures, never that it is unsigned', async () => {
    const fixture = await opened(signatureDenial({ signature: 'upstream-not-asked' }));

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain('The registry it comes from could not be asked for its signatures.');
    expect(remedy).toContain(
      'released/api serves only what a signer it trusts has signed. That is not a known vulnerability. A signature released/api trusts, pulled through released/api, clears it.',
    );
    expect(remedy).not.toContain('unsigned');
  });

  it('names the algorithm not accepted, and that signing again with an accepted one clears it', async () => {
    const fixture = await opened(
      signatureDenial({ signature: 'algorithm-not-accepted', signatureAlgorithm: 'ecdsa-p256' }),
    );

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain('It is signed with ECDSA P-256, which released/api does not accept.');
    expect(remedy).toContain(
      'That is not a known vulnerability. Signing this digest again with an algorithm released/api accepts clears it. So does released/api’s trust policy accepting ECDSA P-256.',
    );
  });

  it('names the log’s algorithm not accepted, and offers a trusted key', async () => {
    const fixture = await opened(
      signatureDenial({
        signature: 'log-algorithm-not-accepted',
        signatureAlgorithm: 'ecdsa-p256',
      }),
    );

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain(
      'The log that recorded its signature signs with ECDSA P-256, which released/api does not accept.',
    );
    expect(remedy).toContain(
      'That is not a known vulnerability. Signing this digest with a key released/api trusts clears it, as does released/api’s trust policy accepting ECDSA P-256.',
    );
    expect(remedy).not.toContain('Signing this digest again');
  });

  it('says when an algorithm not read yet is read', async () => {
    const fixture = await opened(signatureDenial({ signature: 'algorithm-not-known' }));

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain('Which algorithm its signature was made with is not read yet.');
    expect(remedy).toContain(
      'Vauban reads it within a day of its upgrade; pull it again then. Signing this digest again with an algorithm released/api accepts clears it at once.',
    );
  });

  it('says a refusal kept when keys were not yet checked would be judged anew by pulling again', async () => {
    const fixture = await opened(signatureDenial({ signature: 'keys-not-verified' }));

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain(
      'It was refused when Vauban did not verify signatures made with a key.',
    );
    expect(remedy).toContain('That is not a known vulnerability. Vauban does now: pull it again.');
  });

  it('says a refused signature made with a key the repository does not trust, and what clears it', async () => {
    const fixture = await opened(signatureDenial({ signature: 'signed-with-untrusted-key' }));

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain('It is signed only with a key released/api does not trust.');
    expect(remedy).toContain(
      'That is not a known vulnerability. released/api’s trust policy naming this key clears it.',
    );
    expect(remedy).toContain(
      'Signing reads the image first, so it cannot be signed again here: sign it with an identity or a key released/api trusts in a repository that does not require a signature, then promote it to team-a/api. Its signatures go with it.',
    );
  });

  it('says to retry shortly while a newly declared key is still being checked', async () => {
    const fixture = await opened(signatureDenial({ signature: 'check-under-way' }));

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain(
      'released/api has just declared a key, and checking this digest’s signatures against it is still under way.',
    );
    expect(remedy).toContain('That is not a known vulnerability. Retry shortly.');
  });

  it('says no trusted signature was found for a reason it does not know yet, never nothing', async () => {
    const fixture = await opened(signatureDenial({ signature: 'a-reason-not-known-yet' }));

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain('Vauban found no signature released/api trusts.');
    expect(remedy).toContain('That is not a known vulnerability.');
  });

  it('leads from a signature refusal to what the repository that declared it trusts', async () => {
    const fixture = await opened(signatureDenial());

    const link = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('a')).find(
      (anchor) => anchor.textContent?.trim() === 'What released/api trusts',
    );
    expect(link?.getAttribute('href')).toBe('/supply/repositories/released/api#trusted-signers');
  });

  it('offers no way to what the repository trusts when the server offers none', async () => {
    const fixture = await opened(
      signatureDenial({ links: { self: { method: 'GET', href: `/api/denials/${REFERENCE}` } } }),
    );

    expect(page(fixture)).not.toContain('What released/api trusts');
  });

  function refused(kind: string, overrides: object = {}) {
    return denial({
      kind,
      rule: 'required',
      advisory: null,
      severity: null,
      component: null,
      path: null,
      fixedVersion: null,
      waivable: false,
      ...overrides,
    });
  }

  it('names the rule alone for a refusal of a kind it does not know', async () => {
    const fixture = await opened(refused('unknown'));

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain('Refused by rule required.');
    expect(remedy).not.toContain('composition');
  });

  it('says an artefact whose components are not known is not a vulnerability, and what clears it', async () => {
    const fixture = await opened(refused('components'));

    expect(region(fixture, 'What you can do')).toContain(
      'Vauban does not know its components. It reads none in an artefact of this type. That is not a known vulnerability. An SBOM of it, pushed as its referrer and signed by a signer team-a/api trusts, clears it unless a licence rule applies there; so does team-a/api’s policy disabling this rule.',
    );
  });

  it('says an artefact too old for the repository is not a vulnerability, and what clears it', async () => {
    const fixture = await opened(refused('age'));

    expect(region(fixture, 'What you can do')).toContain(
      'It is older than team-a/api allows. That is not a known vulnerability. Moving to a newer build clears it, as does team-a/api’s policy allowing an older one.',
    );
  });

  it('says an artefact judged against advisory data too old is cleared once the feeds sync', async () => {
    const fixture = await opened(refused('advisory-data'));

    expect(region(fixture, 'What you can do')).toContain(
      'It was judged against advisory data older than team-a/api allows: advisory set 42. That is not a known vulnerability. It clears once the advisory feeds sync and it is judged again.',
    );
  });

  it('names the licence the policy does not allow, and what clears it', async () => {
    const fixture = await opened(
      refused('licence', {
        component: OPENSSL,
        path: '/var/lib/dpkg/status',
        licence: { shortfall: 'not-allowed', expression: 'GPL-3.0-only' },
      }),
    );

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain(
      `${OPENSSL} is licensed under GPL-3.0-only, which team-a/api’s policy does not allow. That is not a known vulnerability. Replacing ${OPENSSL} with one under a licence team-a/api allows clears it, as does team-a/api’s policy allowing this licence.`,
    );
    expect(remedy).toContain('Found at /var/lib/dpkg/status');
  });

  it('says a licence that could not be determined, and that a version declaring it clears it', async () => {
    const fixture = await opened(
      refused('licence', { component: OPENSSL, licence: { shortfall: 'undetermined' } }),
    );

    expect(region(fixture, 'What you can do')).toContain(
      `Vauban could not determine the licence of ${OPENSSL}, and team-a/api’s policy refuses what it cannot tell. That is not a known vulnerability. A version of ${OPENSSL} that declares its licence clears it, as does team-a/api’s policy accepting an undetermined licence.`,
    );
  });

  it('claims neither case for a licence refusal kept before they were told apart', async () => {
    const fixture = await opened(refused('licence', { component: OPENSSL }));

    expect(region(fixture, 'What you can do')).toContain(
      `${OPENSSL} was refused by team-a/api’s policy on licences. That is not a known vulnerability. If its licence is not allowed, replacing ${OPENSSL} with one under a licence team-a/api allows clears it, as does team-a/api’s policy allowing that licence. If its licence could not be determined, a version that declares it clears it, as does team-a/api’s policy accepting an undetermined licence.`,
    );
  });

  function provenanceRefused(provenance: object) {
    return refused('provenance', { trustDeclaredBy: 'released/api', provenance });
  }

  it('names the rule alone for a provenance shortfall it does not know yet', async () => {
    const fixture = await opened(provenanceRefused({ shortfall: 'a-shortfall-not-known-yet' }));

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain('Refused by rule required.');
    expect(remedy).not.toContain('composition');
  });

  it('says Vauban reads no provenance for an artefact of this kind, and only the policy clears it', async () => {
    const fixture = await opened(provenanceRefused({ shortfall: 'never-read-for-this-kind' }));

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain(
      'Vauban does not read provenance for this kind of artefact, so a rule requiring one refuses it.',
    );
    expect(remedy).toContain(
      'That is not a known vulnerability. Only team-a/api’s policy no longer requiring provenance clears it.',
    );
  });

  it('says the registry it comes from could not be asked for its provenance, never that none is attached', async () => {
    const fixture = await opened(provenanceRefused({ shortfall: 'upstream-not-asked' }));

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain('The registry it comes from could not be asked for its provenance.');
    expect(remedy).toContain(
      'That is not a known vulnerability. Attaching a provenance signed by a signer released/api trusts clears it.',
    );
    expect(remedy).not.toContain('No provenance is attached');
  });

  it('says no provenance is attached, and attaching one signed by a trusted signer clears it', async () => {
    const fixture = await opened(provenanceRefused({ shortfall: 'none-attached' }));

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain('No provenance is attached to it.');
    expect(remedy).toContain(
      'That is not a known vulnerability. Attaching a provenance signed by a signer released/api trusts clears it.',
    );
  });

  it('names the builder and the source the rule requires in what clears a missing provenance', async () => {
    const fixture = await opened(
      provenanceRefused({
        shortfall: 'none-attached',
        requiredBuilder: 'https://github.com/acme/workflows',
        requiredSource: 'https://github.com/acme/app',
      }),
    );

    expect(region(fixture, 'What you can do')).toContain(
      'Attaching a provenance signed by a signer released/api trusts, built by https://github.com/acme/workflows from https://github.com/acme/app, clears it.',
    );
  });

  it('names only the builder the rule requires when it requires no source', async () => {
    const fixture = await opened(
      provenanceRefused({
        shortfall: 'none-attached',
        requiredBuilder: 'https://github.com/acme/workflows',
      }),
    );

    expect(region(fixture, 'What you can do')).toContain(
      'Attaching a provenance signed by a signer released/api trusts, built by https://github.com/acme/workflows, clears it.',
    );
  });

  it('says why a provenance does not verify, and attaching one a trusted signer signed clears it', async () => {
    const fixture = await opened(
      provenanceRefused({
        shortfall: 'unverified',
        notVerifiedBecause: 'It is about another artefact.',
        requiredSource: 'https://github.com/acme/app',
      }),
    );

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain('Its provenance does not verify. It is about another artefact.');
    expect(remedy).toContain(
      'That is not a known vulnerability. Attaching one that verifies, signed by a signer released/api trusts, built from https://github.com/acme/app, clears it.',
    );
  });

  it('names the untrusted signer of a provenance, and what clears it', async () => {
    const fixture = await opened(
      provenanceRefused({
        shortfall: 'signed-by-untrusted',
        signedBy: { identity: 'dev@contractor.example', issuer: 'https://accounts.google.com' },
      }),
    );

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain(
      'Its provenance is signed only by dev@contractor.example, identity issued by https://accounts.google.com, a signer released/api does not trust.',
    );
    expect(remedy).toContain(
      'That is not a known vulnerability. Attaching one signed by a signer released/api trusts clears it, as does released/api’s trust policy naming this signer.',
    );
  });

  it('names what a provenance claims against what the rule requires, and what clears it', async () => {
    const fixture = await opened(
      provenanceRefused({
        shortfall: 'built-elsewhere',
        builder: 'https://ci.contractor.example',
        source: 'https://git.contractor.example/app',
        requiredBuilder: 'https://github.com/acme/workflows',
        requiredSource: 'https://github.com/acme/app',
      }),
    );

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain(
      'Its provenance names the builder https://ci.contractor.example and the source https://git.contractor.example/app, where team-a/api requires the builder https://github.com/acme/workflows and the source https://github.com/acme/app.',
    );
    expect(remedy).toContain(
      'That is not a known vulnerability. Building it where team-a/api requires, and attaching that provenance, clears it.',
    );
  });

  it('explains a refusal for age by the date the age is counted from, not as a composition', async () => {
    const fixture = await opened(
      denial({
        rule: 'recent',
        kind: 'age',
        advisory: null,
        severity: null,
        component: null,
        path: null,
        fixedVersion: null,
        ageCountedFrom: '2026-11-01T09:30:00Z',
        waivable: false,
      }),
    );

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain(
      'It is older than team-a/api allows: its age is counted from 2026-11-01.',
    );
    expect(remedy).toContain(
      'Moving to a newer build clears it, as does team-a/api’s policy allowing an older one.',
    );
    expect(remedy).not.toContain('composition');
  });

  it('says the refusal still stands', async () => {
    const fixture = await opened();

    expect(page(fixture)).toContain('This refusal still stands.');
  });

  it('says a refusal judged again alike still stands, against the newer advisory set', async () => {
    const fixture = await opened(
      denial({
        standing: { state: 'stands', current: { verdict: 'non-compliant', advisorySet: 57 } },
      }),
    );

    expect(page(fixture)).toContain(
      'This refusal still stands. It now stands against advisory set 57.',
    );
  });

  it('says nothing more of a refusal still standing against the advisory set it was judged on', async () => {
    const fixture = await opened();

    expect(page(fixture)).not.toContain('It now stands against');
  });

  it('marks a superseded refusal and says what the artefact’s verdict is now', async () => {
    const fixture = await opened(
      denial({
        standing: { state: 'superseded', current: { verdict: 'compliant', advisorySet: 57 } },
      }),
    );

    expect(page(fixture)).toContain(
      'Superseded: against advisory set 57 the artefact is now compliant.',
    );
  });

  const gate = (fixture: ComponentFixture<Denial>) =>
    (fixture.nativeElement as HTMLElement).querySelector('vb-drawing img')?.getAttribute('src');

  it('shows the gate shut while the refusal stands', async () => {
    const fixture = await opened(
      denial({
        standing: { state: 'stands', current: { verdict: 'non-compliant', advisorySet: 57 } },
      }),
    );

    expect(gate(fixture)).toContain('gate-refused');
  });

  it('shows the gate open once the artefact is compliant', async () => {
    const fixture = await opened(
      denial({
        standing: { state: 'superseded', current: { verdict: 'compliant', advisorySet: 57 } },
      }),
    );

    expect(gate(fixture)).toContain('gate-served');
  });

  it('shows the gate only drawn up while no verdict is held', async () => {
    const fixture = await opened(denial({ standing: { state: 'unknown' } }));

    expect(gate(fixture)).toContain('gate-unjudged');
  });

  it('offers no way to clear a refusal that no longer stands', async () => {
    const fixture = await opened(
      denial({
        standing: { state: 'superseded', current: { verdict: 'compliant', advisorySet: 57 } },
      }),
    );

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain('This refusal no longer stands: there is nothing to clear.');
    expect(remedy).not.toContain('Upgrade');
  });

  const IN_FORCE = { method: 'GET', href: '/api/denials/dn_0190f3a2b7c84d1e9f00a1b2c3d4e5f9' };

  it('leads to the refusal now in force when the artefact is still refused for another reason', async () => {
    const fixture = await opened(
      denial({
        standing: {
          state: 'superseded',
          current: { verdict: 'non-compliant', advisorySet: 57, denial: IN_FORCE },
        },
      }),
    );
    server
      .expectOne({ method: 'GET', url: IN_FORCE.href })
      .flush(denial({ reference: 'dn_0190f3a2b7c84d1e9f00a1b2c3d4e5f9', rule: 'no-high' }), OK);
    await settled(fixture);

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain(
      'This refusal no longer stands, but team-a/api still refuses it, now by rule no-high.',
    );
    expect(remedy).not.toContain('nothing to clear');
    expect(
      (fixture.nativeElement as HTMLElement)
        .querySelector('a[href="/supply/denials/dn_0190f3a2b7c84d1e9f00a1b2c3d4e5f9"]')
        ?.textContent?.trim(),
    ).toBe('See the refusal now in force');
  });

  it('claims nothing is left to clear only once the artefact is compliant again', async () => {
    const fixture = await opened(
      denial({
        standing: { state: 'superseded', current: { verdict: 'unevaluable', advisorySet: 57 } },
      }),
    );

    const remedy = region(fixture, 'What you can do');
    expect(remedy).toContain('This refusal no longer stands.');
    expect(remedy).not.toContain('nothing to clear');
    expect(remedy).not.toContain('Upgrade');
  });

  it('leads from the verdict that superseded it to the advisory set behind it', async () => {
    const fixture = await opened(
      denial({
        standing: { state: 'superseded', current: { verdict: 'compliant', advisorySet: 57 } },
      }),
    );

    const link = (fixture.nativeElement as HTMLElement).querySelector<HTMLAnchorElement>(
      'a[href^="/supply/advisories/"]',
    );
    expect(link?.textContent?.trim()).toBe('advisory set 57');
    expect(link?.getAttribute('href')).toBe('/supply/advisories/57');
  });

  it('says when no verdict is held for the artefact now', async () => {
    const fixture = await opened(denial({ standing: { state: 'unknown' } }));

    expect(page(fixture)).toContain('No verdict is held for this artefact now.');
  });

  it('tells a person who may not waive who can, and offers a summary to send them', async () => {
    const fixture = await opened();
    const copy = vi.spyOn(TestBed.inject(Clipboard), 'copy').mockReturnValue(true);

    expect((fixture.nativeElement as HTMLElement).querySelector('form')).toBeNull();
    expect(waiverRoute(fixture)?.textContent).toContain(
      'A waiver can be granted by anyone who may waive in team-a/api.',
    );
    button(fixture, 'Copy a summary to send')?.click();

    expect(copy).toHaveBeenCalledWith(
      [
        REFERENCE,
        `${location.origin}/supply/denials/${REFERENCE}`,
        'no-critical',
        'CVE-2026-1234',
        OPENSSL,
        'team-a/api',
      ].join('\n'),
    );
  });

  it('offers no waiver route once the refusal is superseded', async () => {
    const fixture = await opened(
      denial({
        standing: { state: 'superseded', current: { verdict: 'compliant', advisorySet: 57 } },
      }),
    );

    expect(waiverRoute(fixture)).toBeNull();
  });

  function waivable() {
    return denial({
      links: {
        self: { method: 'GET', href: `/api/denials/${REFERENCE}` },
        waive: WAIVE,
        consequence: CONSEQUENCE,
      },
    });
  }

  function justified(fixture: ComponentFixture<Denial>) {
    const element = fixture.nativeElement as HTMLElement;
    const justification = element.querySelector('#waiver-justification') as HTMLTextAreaElement;
    justification.value = 'Not reachable from the service';
    justification.dispatchEvent(new Event('input'));
    const expires = element.querySelector('#waiver-expiry') as HTMLInputElement;
    expires.value = '2027-01-05';
    expires.dispatchEvent(new Event('input'));
    fixture.detectChanges();
  }

  async function reviewed(fixture: ComponentFixture<Denial>) {
    button(fixture, 'Review')!.click();
    await settled(fixture);
    const asked = server.expectOne({ method: 'POST', url: CONSEQUENCE.href });
    asked.flush({ covers: COVERS, moreCovered: 0, leavesOut: [], suppressedFindings: 1 }, OK);
    await settled(fixture);
    return asked.request.body;
  }

  it('says under each mandatory waiver field why it is mandatory, the expiry saying what it ends', async () => {
    const fixture = await opened(waivable());
    const element = fixture.nativeElement as HTMLElement;

    const hintOf = (id: string) =>
      element
        .querySelector(`#${element.querySelector(`#${id}`)?.getAttribute('aria-describedby')}`)
        ?.textContent?.trim();
    expect(hintOf('waiver-justification')).toBe(
      'Recorded in the audit trail and shown to whoever is refused.',
    );
    expect(hintOf('waiver-expiry')).toBe(
      'It ends at 00:00 UTC on that day, 2099-03-24 at the latest. If the finding is still there, the refusal returns.',
    );
  });

  it('asks only why and until when, the denial fixing the repository, advisory, artefact and component', async () => {
    const fixture = await opened(waivable());
    const element = fixture.nativeElement as HTMLElement;

    const asked = ['repository', 'advisory', 'artefact', 'component', 'breadth-finding'].filter(
      (field) => element.querySelector(`#waiver-${field}`),
    );
    expect(asked).toEqual([]);
  });

  it('shows what the waiver the denial offers would suppress before granting it', async () => {
    const fixture = await opened(waivable());
    justified(fixture);

    const asked = await reviewed(fixture);

    expect(asked).toEqual(WAIVE.prefill);
    expect(page(fixture)).toContain('It would suppress 1 finding.');
  });

  it('says what the waiver the denial offers would reach before granting it', async () => {
    const fixture = await opened(waivable());
    justified(fixture);

    await reviewed(fixture);

    expect(page(fixture)).toContain(
      `It would waive CVE-2026-1234 for ${OPENSSL} in artefact sha256:4f2a9c0e7b1d, in team-a/api.`,
    );
  });

  it('names the record the waiver the denial offers would cover, and every id it stands for', async () => {
    const fixture = await opened(waivable());
    justified(fixture);

    await reviewed(fixture);

    expect(page(fixture)).toContain('Covers GHSA-2026-aaaa-bbbb, also known as CVE-2026-9999.');
  });

  it('grants the waiver the server offers, prefilled with the finding, once its consequence is shown', async () => {
    const fixture = await opened(waivable());
    justified(fixture);
    await reviewed(fixture);

    button(fixture, 'Grant waiver')!.click();
    await settled(fixture);
    const granted = server.expectOne({ method: 'POST', url: '/api/waivers' });
    granted.flush({}, { status: 201, statusText: 'Created' });
    await settled(fixture);
    server.expectOne({ method: 'GET', url: `/api/denials/${REFERENCE}` }).flush(waivable(), OK);
    await settled(fixture);

    expect(granted.request.body).toEqual({
      ...WAIVE.prefill,
      justification: 'Not reachable from the service',
      expiresAt: '2027-01-05T00:00:00Z',
    });
    expect(page(fixture)).toContain('Waiver granted.');
  });

  /** The denial as the server answers it once waived: superseded, and no longer offering a waiver. */
  const WAIVED = {
    ...waivable(),
    waivable: false,
    links: { self: { method: 'GET', href: `/api/denials/${REFERENCE}` } },
    standing: { state: 'superseded', current: { verdict: 'compliant', advisorySet: 42 } },
  };

  /** Grants the waiver reviewed, the server answering as it creates it, then reading it again. */
  async function granted(fixture: ComponentFixture<Denial>, again: object = WAIVED) {
    button(fixture, 'Grant waiver')!.click();
    await settled(fixture);
    server
      .expectOne({ method: 'POST', url: '/api/waivers' })
      .flush({}, { status: 201, statusText: 'Created' });
    await settled(fixture);
    server.expectOne({ method: 'GET', url: `/api/denials/${REFERENCE}` }).flush(again, OK);
    await settled(fixture);
  }

  it('reads the refusal again once its waiver is granted, and says it no longer stands', async () => {
    const fixture = await opened(waivable());
    justified(fixture);
    await reviewed(fixture);

    await granted(fixture);

    expect(page(fixture)).toContain(
      'Superseded: against advisory set 42 the artefact is now compliant.',
    );
    expect(page(fixture)).not.toContain('This refusal still stands.');
  });

  it('says the refusal’s new standing where a screen reader was already listening', async () => {
    const fixture = await opened(waivable());
    justified(fixture);
    await reviewed(fixture);
    const listening = (fixture.nativeElement as HTMLElement).querySelector(
      '[aria-label="Whether this refusal stands"]',
    );
    expect(listening?.getAttribute('role')).toBe('status');

    await granted(fixture);

    expect(listening?.isConnected).toBe(true);
    expect(listening?.textContent).toContain('Superseded');
  });

  it('says the waiver is granted only once the refusal’s new standing is read', async () => {
    const fixture = await opened(waivable());
    justified(fixture);
    await reviewed(fixture);

    button(fixture, 'Grant waiver')!.click();
    await settled(fixture);
    server
      .expectOne({ method: 'POST', url: '/api/waivers' })
      .flush({}, { status: 201, statusText: 'Created' });
    await settled(fixture);
    const beforeReadAgain = page(fixture);
    server.expectOne({ method: 'GET', url: `/api/denials/${REFERENCE}` }).flush(WAIVED, OK);
    await settled(fixture);

    expect(beforeReadAgain).not.toContain('Waiver granted.');
    expect(page(fixture)).toContain('Waiver granted.');
    expect(page(fixture)).toContain('Superseded');
  });

  it('keeps the waiver granted in view once the refusal it cleared is superseded', async () => {
    const fixture = await opened(waivable());
    justified(fixture);
    await reviewed(fixture);

    await granted(fixture);

    expect(waiverRoute(fixture)?.textContent).toContain('Waiver granted.');
  });

  it('says a waiver is granted where a screen reader was already listening', async () => {
    const fixture = await opened(waivable());
    justified(fixture);
    await reviewed(fixture);
    const listening = Array.from(waiverRoute(fixture)!.querySelectorAll('[role="status"]')).at(-1);
    expect(listening?.textContent?.trim()).toBe('');

    await granted(fixture);

    expect(listening?.isConnected).toBe(true);
    expect(listening?.textContent?.trim()).toBe('Waiver granted.');
  });

  it('keeps focus with the waiver once it is granted', async () => {
    const fixture = await opened(waivable());
    justified(fixture);
    await reviewed(fixture);
    button(fixture, 'Grant waiver')!.focus();

    await granted(fixture);

    expect(document.activeElement).toBe(waiverRoute(fixture)!.querySelector('summary'));
  });

  it('leaves focus where it is when the waiver is refused', async () => {
    const fixture = await opened(waivable());
    justified(fixture);
    await reviewed(fixture);
    const grant = button(fixture, 'Grant waiver')!;
    grant.focus();

    grant.click();
    await settled(fixture);
    server
      .expectOne({ method: 'POST', url: '/api/waivers' })
      .flush(
        { type: 'about:blank', detail: 'It outlasts the longest waiver.', status: 422 },
        { status: 422, statusText: 'Unprocessable Entity' },
      );
    await settled(fixture);

    expect(document.activeElement).not.toBe(waiverRoute(fixture)!.querySelector('summary'));
  });

  const OTHER = 'dn_0190f3a2b7c84d1e9f00a1b2c3d4e5f7';

  /** Another denial, as opened from the browser's history in the same page. */
  function another(overrides: object = {}) {
    return denial({
      reference: OTHER,
      links: { self: { method: 'GET', href: `/api/denials/${OTHER}` }, waive: null },
      ...overrides,
    });
  }

  async function openedAnother(fixture: ComponentFixture<Denial>, answer: object) {
    fixture.componentRef.setInput('reference', OTHER);
    fixture.detectChanges();
    server.expectOne({ method: 'GET', url: `/api/denials/${OTHER}` }).flush(answer, OK);
    await settled(fixture);
  }

  it('says nothing of a waiver granted on another denial opened before', async () => {
    const fixture = await opened(waivable());
    justified(fixture);
    await reviewed(fixture);
    await granted(fixture);

    await openedAnother(fixture, another({ waivable: false }));

    expect(page(fixture)).toContain('This refusal still stands.');
    expect(page(fixture)).not.toContain('Waiver granted.');
  });

  it('offers the waiver of a denial opened after another was waived', async () => {
    const fixture = await opened(waivable());
    justified(fixture);
    await reviewed(fixture);
    await granted(fixture);

    await openedAnother(
      fixture,
      another({
        links: {
          self: { method: 'GET', href: `/api/denials/${OTHER}` },
          waive: WAIVE,
          consequence: CONSEQUENCE,
        },
      }),
    );

    expect(page(fixture)).not.toContain('Waiver granted.');
    expect(button(fixture, 'Review')).toBeDefined();
  });

  it('keeps a waiver answered late off the denial opened since', async () => {
    const fixture = await opened(waivable());
    justified(fixture);
    await reviewed(fixture);
    button(fixture, 'Grant waiver')!.click();
    await settled(fixture);
    const granting = server.expectOne({ method: 'POST', url: '/api/waivers' });

    await openedAnother(fixture, another({ waivable: false }));
    granting.flush({}, { status: 201, statusText: 'Created' });
    await settled(fixture);

    expect(page(fixture)).not.toContain('Waiver granted.');
    expect(page(fixture)).toContain('This refusal still stands.');
  });

  it('keeps a waiver refused late off the denial opened since', async () => {
    const fixture = await opened(waivable());
    justified(fixture);
    await reviewed(fixture);
    button(fixture, 'Grant waiver')!.click();
    await settled(fixture);
    const granting = server.expectOne({ method: 'POST', url: '/api/waivers' });

    await openedAnother(
      fixture,
      another({
        links: {
          self: { method: 'GET', href: `/api/denials/${OTHER}` },
          waive: WAIVE,
          consequence: CONSEQUENCE,
        },
      }),
    );
    granting.flush(
      { type: 'about:blank', detail: 'It outlasts the longest waiver.', status: 422 },
      { status: 422, statusText: 'Unprocessable Entity' },
    );
    await settled(fixture);

    expect(page(fixture)).not.toContain('It outlasts the longest waiver.');
  });

  it('keeps a review answered late off the denial opened since', async () => {
    const fixture = await opened(waivable());
    justified(fixture);
    button(fixture, 'Review')!.click();
    await settled(fixture);
    const counting = server.expectOne({ method: 'POST', url: CONSEQUENCE.href });

    await openedAnother(
      fixture,
      another({
        links: {
          self: { method: 'GET', href: `/api/denials/${OTHER}` },
          waive: WAIVE,
          consequence: CONSEQUENCE,
        },
      }),
    );
    counting.flush({ covers: COVERS, moreCovered: 0, leavesOut: [], suppressedFindings: 1 }, OK);
    await settled(fixture);

    expect(button(fixture, 'Grant waiver')).toBeUndefined();
  });

  it('keeps a review refused late off the denial opened since', async () => {
    const fixture = await opened(waivable());
    justified(fixture);
    button(fixture, 'Review')!.click();
    await settled(fixture);
    const counting = server.expectOne({ method: 'POST', url: CONSEQUENCE.href });

    await openedAnother(
      fixture,
      another({
        links: {
          self: { method: 'GET', href: `/api/denials/${OTHER}` },
          waive: WAIVE,
          consequence: CONSEQUENCE,
        },
      }),
    );
    counting.flush(
      { type: 'about:blank', detail: 'The waiver cannot be counted.', status: 422 },
      { status: 422, statusText: 'Unprocessable Entity' },
    );
    await settled(fixture);

    expect(page(fixture)).not.toContain('The waiver cannot be counted.');
  });

  it('shows the server refusing to resolve the reference, in place', async () => {
    const fixture = TestBed.createComponent(Denial);
    fixture.componentRef.setInput('reference', REFERENCE);
    fixture.detectChanges();
    server.expectOne(`/api/denials/${REFERENCE}`).flush(
      {
        type: 'urn:vauban:problem:denial-unknown',
        detail: 'No denial you may read is known under this reference.',
        status: 404,
      },
      { status: 404, statusText: 'Not Found' },
    );
    await settled(fixture);

    expect(page(fixture)).toContain('No denial you may read is known under this reference.');
    expect(page(fixture)).toContain('Look the artefact up in Artefacts to see its verdict now.');
    const link = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('a')).find(
      (anchor) => anchor.textContent?.trim() === 'Artefacts',
    );
    expect(link?.getAttribute('href')).toBe('/supply/artefacts');
  });

  it('says it cannot be read for now when the home cannot be read', async () => {
    const unreading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush(null, { status: 502, statusText: 'Bad Gateway' });
    await unreading;
    const fixture = TestBed.createComponent(Denial);
    fixture.componentRef.setInput('reference', REFERENCE);
    fixture.detectChanges();
    await settled(fixture);

    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      'The denial is unavailable for now. Try again in a moment.',
    );
  });
});
