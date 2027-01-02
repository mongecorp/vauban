import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ApiHome } from '@core/api-home/api-home';
import { Waivers } from './waivers';
import { dismissToasts, toasted } from '@core/toasts/toasts.testing';
import { pressWhileBusy } from '@shared/sending.testing';

const REGISTER = { method: 'GET', href: '/api/waivers' };
const ENDED = { method: 'GET', href: '/api/waivers?ended=true' };
const GRANT = { method: 'POST', href: '/api/waivers', latestExpiry: '2099-03-24' };
const CONSEQUENCE = { method: 'POST', href: '/api/waiver-consequences' };

const ARTEFACT = 'sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e';
const OPENSSL = 'pkg:deb/debian/openssl@3.0.9-1';

const EXPIRING = {
  id: '0190c8f0-0000-7000-8000-0000000000w1',
  advisory: 'CVE-2026-1234',
  scope: { kind: 'finding', artefact: ARTEFACT, component: OPENSSL },
  repository: 'team-a/api',
  justification: 'Not reachable from the service',
  grantedAt: '2026-11-10T09:00:00Z',
  expiresAt: '2026-12-10T09:00:00Z',
  coversUpstream: false,
  endedAt: null,
  standing: 'expiring',
  revoke: { method: 'DELETE', href: '/api/waivers/0190c8f0-0000-7000-8000-0000000000w1' },
};

const IN_FORCE = {
  ...EXPIRING,
  id: '0190c8f0-0000-7000-8000-0000000000w2',
  advisory: 'CVE-2026-5678',
  scope: { kind: 'artefact', artefact: ARTEFACT },
  expiresAt: '2027-02-01T09:00:00Z',
  standing: 'in-force',
  revoke: { method: 'DELETE', href: '/api/waivers/0190c8f0-0000-7000-8000-0000000000w2' },
};

const REVOKED = {
  ...EXPIRING,
  id: '0190c8f0-0000-7000-8000-0000000000w3',
  advisory: 'CVE-2025-0001',
  endedAt: '2026-12-01T15:00:00Z',
  standing: 'revoked',
  revoke: null,
};

function register(overrides: object = {}) {
  return {
    waivers: [EXPIRING, IN_FORCE],
    next: null,
    inForceCount: 2,
    endedCount: 1,
    grantable: ['team-a/api', 'team-b/web'],
    affordances: { grant: GRANT, consequence: CONSEQUENCE, ended: ENDED },
    ...overrides,
  };
}

const OK = { status: 200, statusText: 'OK' };
const CREATED = { status: 201, statusText: 'Created' };
const NO_CONTENT = { status: 204, statusText: 'No Content' };
const UNPROCESSABLE = { status: 422, statusText: 'Unprocessable Entity' };

describe('Waivers', () => {
  let server: HttpTestingController;

  beforeEach(() => dismissToasts());

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    server = TestBed.inject(HttpTestingController);
  });

  afterEach(() => server.verify());

  async function served(affordances: object = { waivers: REGISTER }) {
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances });
    await loading;
  }

  async function opened(answer: object = register()) {
    await served();
    const fixture = TestBed.createComponent(Waivers);
    fixture.detectChanges();
    server.expectOne({ method: 'GET', url: REGISTER.href }).flush(answer, OK);
    await settled(fixture);
    return fixture;
  }

  async function settled(fixture: ComponentFixture<Waivers>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  function text(fixture: ComponentFixture<Waivers>) {
    return (fixture.nativeElement as HTMLElement).textContent ?? '';
  }

  /** What each waiver listed says, in order. */
  function listed() {
    return Array.from(document.querySelectorAll('tbody[vbWaiverRow]'), (row) =>
      (row.textContent ?? '').replace(/\s+/g, ' ').trim(),
    );
  }

  /** The page, with the form that grants a waiver open. */
  async function asking(answer: object = register()) {
    const fixture = await opened(answer);
    control('Grant a waiver')!.click();
    await settled(fixture);
    return fixture;
  }

  /** The page, turned to the waivers that have ended. */
  async function ended(waivers: object[] = [REVOKED], next: object | null = null) {
    const fixture = await opened();
    control('Ended (1)')!.click();
    await settled(fixture);
    server.expectOne({ method: 'GET', url: ENDED.href }).flush(register({ waivers, next }), OK);
    await settled(fixture);
    return fixture;
  }

  async function unfolded(fixture: ComponentFixture<Waivers>, advisory: string) {
    control(advisory)!.click();
    await settled(fixture);
  }

  function form() {
    return document.querySelector('[role="dialog"]')?.textContent ?? '';
  }

  function control(name: string) {
    return Array.from(document.querySelectorAll<HTMLButtonElement>('button')).find(
      (button) => button.getAttribute('aria-label') === name || button.textContent?.trim() === name,
    );
  }

  function field(label: string) {
    const labelled = Array.from(document.querySelectorAll('label')).find(
      (candidate) => candidate.textContent?.trim() === label,
    );
    return document.getElementById(labelled!.htmlFor) as HTMLInputElement &
      HTMLSelectElement &
      HTMLTextAreaElement;
  }

  function type(label: string, value: string) {
    const typed = field(label);
    typed.value = value;
    typed.dispatchEvent(new Event('input'));
    typed.dispatchEvent(new Event('blur'));
  }

  function described(fixture: ComponentFixture<Waivers>, justification = 'Not reachable') {
    type('Advisory (required)', 'CVE-2026-9999');
    type('Artefact digest (required)', ARTEFACT);
    type('Component purl (required)', OPENSSL);
    type('Justification (required)', justification);
    type('Expires on (required)', '2027-01-05');
    fixture.detectChanges();
  }

  /** What the server answers a waiver covers: the record the advisory names, and every id it is. */
  const COVERS = [
    { record: 'GHSA-2026-aaaa-bbbb', alsoKnownAs: ['CVE-2026-9999', 'CVE-2026-5678'] },
  ];

  async function reviewed(fixture: ComponentFixture<Waivers>, suppressed = 1) {
    control('Review')!.click();
    await settled(fixture);
    const asked = server.expectOne({ method: 'POST', url: CONSEQUENCE.href });
    asked.flush(
      { covers: COVERS, moreCovered: 0, leavesOut: [], suppressedFindings: suppressed },
      OK,
    );
    await settled(fixture);
    return asked.request.body;
  }

  it('draws a signed pass while no waiver was ever granted', async () => {
    const fixture = await opened(register({ waivers: [], inForceCount: 0, endedCount: 0 }));

    expect((fixture.nativeElement as HTMLElement).querySelector('vb-drawing')).not.toBeNull();
  });

  it('draws nothing beside the waivers it holds', async () => {
    const fixture = await opened();

    expect((fixture.nativeElement as HTMLElement).querySelector('vb-drawing')).toBeNull();
  });

  it('draws nothing where the only waivers it holds have ended', async () => {
    const fixture = await opened(register({ waivers: [], inForceCount: 0 }));

    expect((fixture.nativeElement as HTMLElement).querySelector('vb-drawing')).toBeNull();
    expect(text(fixture)).toContain('No waiver is in force.');
  });

  it('marks a waiver that expires within seven days, and no other', async () => {
    await opened();

    expect(listed()).toEqual([
      expect.stringMatching(/CVE-2026-1234.*2026-12-10.*within 7 days/),
      expect.not.stringContaining('within 7 days'),
    ]);
  });

  it('counts the waivers in force and those ended, though it lists a page of them', async () => {
    await opened(register({ inForceCount: 120, endedCount: 64 }));

    expect(control('In force (120)')).toBeDefined();
    expect(control('Ended (64)')).toBeDefined();
  });

  it('keeps an ended waiver listed for audit, with nothing to revoke', async () => {
    await ended();

    expect(listed().at(-1)).toMatch(/CVE-2025-0001.*revoked 2026-12-01/);
    expect(
      control(`Revoke the waiver of CVE-2025-0001 for ${OPENSSL} in ${ARTEFACT}…`),
    ).toBeUndefined();
  });

  it('offers no more waivers where the page is the last', async () => {
    await opened();

    expect(control('Show more')).toBeUndefined();
  });

  it('adds the next page under the waivers in force when asked for more', async () => {
    const next = { method: 'GET', href: '/api/waivers?after=1.w2' };
    const fixture = await opened(register({ waivers: [EXPIRING], next }));

    control('Show more')!.click();
    await settled(fixture);
    server
      .expectOne({ method: 'GET', url: next.href })
      .flush(register({ waivers: [IN_FORCE] }), OK);
    await settled(fixture);

    expect(listed()).toEqual([
      expect.stringContaining('CVE-2026-1234'),
      expect.stringContaining('CVE-2026-5678'),
    ]);
    expect(control('Show more')).toBeUndefined();
  });

  it('adds the next page under the ended waivers when asked for more', async () => {
    const next = { method: 'GET', href: '/api/waivers?ended=true&after=1.w3' };
    const fixture = await ended([REVOKED], next);

    control('Show more')!.click();
    await settled(fixture);
    const older = { ...REVOKED, id: 'older', advisory: 'CVE-2024-0001' };
    server.expectOne({ method: 'GET', url: next.href }).flush(register({ waivers: [older] }), OK);
    await settled(fixture);

    expect(listed().slice(-2)).toEqual([
      expect.stringContaining('CVE-2025-0001'),
      expect.stringContaining('CVE-2024-0001'),
    ]);
  });

  it('keeps the waivers it lists when the next page cannot be read', async () => {
    const next = { method: 'GET', href: '/api/waivers?after=1.w2' };
    const fixture = await opened(register({ next }));

    control('Show more')!.click();
    await settled(fixture);
    server
      .expectOne({ method: 'GET', url: next.href })
      .flush(null, { status: 502, statusText: 'Bad Gateway' });
    await settled(fixture);

    expect(listed()).toHaveLength(2);
    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      'The waiver register is unavailable for now.',
    );
    expect(control('Show more')).toBeDefined();
  });

  it('says a waiver covers what comes from its advisory alone, where it does', async () => {
    const fixture = await opened(
      register({ waivers: [EXPIRING, { ...IN_FORCE, coversUpstream: true }] }),
    );

    await unfolded(fixture, 'CVE-2026-1234');
    await unfolded(fixture, 'CVE-2026-5678');

    expect(listed()).toEqual([
      expect.not.stringContaining('Also covers any advisory'),
      expect.stringContaining(
        'Also covers any advisory that comes from CVE-2026-5678 alone, even one published since it was granted.',
      ),
    ]);
  });

  it.each(['expired', 'revoked', 'lapsed'])(
    'says no more of what comes from its advisory once a waiver has %s',
    async (standing) => {
      const fixture = await ended([{ ...REVOKED, coversUpstream: true, standing }]);

      await unfolded(fixture, 'CVE-2025-0001');

      expect(listed().at(-1)).toContain(standing);
      expect(listed().at(-1)).not.toContain('Also covers any advisory');
    },
  );

  it('names what each waiver covers, in the words of its scope', async () => {
    await opened();

    expect(listed()).toEqual([
      expect.stringContaining(`${OPENSSL} in sha256:4f2a9c0e7b1d`),
      expect.stringContaining('every finding in sha256:4f2a9c0e7b1d'),
    ]);
  });

  it('shows the whole digest and justification under a waiver, once unfolded', async () => {
    const fixture = await opened();
    expect(control('CVE-2026-1234')!.getAttribute('aria-expanded')).toBe('false');

    await unfolded(fixture, 'CVE-2026-1234');

    expect(control('CVE-2026-1234')!.getAttribute('aria-expanded')).toBe('true');
    expect(listed()[0]).toContain(`${OPENSSL} in ${ARTEFACT}`);
    expect(listed()[0]).toContain('“Not reachable from the service”');
  });

  it('says so when this install keeps no waiver register, and asks for none', async () => {
    await served({});
    const fixture = TestBed.createComponent(Waivers);
    fixture.detectChanges();
    await settled(fixture);

    expect(text(fixture)).toContain('This install keeps no waiver register.');
  });

  it('offers no grant to whoever may waive nowhere', async () => {
    const fixture = await opened(register({ grantable: [], affordances: {} }));

    expect(text(fixture)).toContain('You may grant a waiver in no repository.');
    expect(control('Grant a waiver')).toBeUndefined();
  });

  it('says why the justification and the expiry are mandatory', async () => {
    const fixture = await asking();

    expect(form()).toContain('Recorded in the audit trail and shown to whoever is refused.');
  });

  it('announces why the justification is mandatory with the field itself', async () => {
    await asking();

    const hint = document.getElementById(
      field('Justification (required)').getAttribute('aria-describedby') ?? '',
    );
    expect(hint?.textContent?.trim()).toBe(
      'Recorded in the audit trail and shown to whoever is refused.',
    );
  });

  it('announces with the expiry that a waiver always ends, and what its end brings back', async () => {
    await asking();

    const hint = document.getElementById(
      field('Expires on (required)').getAttribute('aria-describedby') ?? '',
    );
    expect(hint?.textContent?.trim()).toBe(
      'It ends at 00:00 UTC on that day, 2099-03-24 at the latest. If the finding is still there, the refusal returns.',
    );
  });

  it('asks nothing until the waiver is justified', async () => {
    const fixture = await asking();
    described(fixture, '');

    control('Review')!.click();
    await settled(fixture);

    expect(form()).toContain('A justification is required.');
  });

  it('shows what a waiver of the finding would suppress, and when it expires, before granting', async () => {
    const fixture = await asking();
    described(fixture);

    const asked = await reviewed(fixture);

    expect(asked).toEqual({
      advisory: 'CVE-2026-9999',
      scope: { kind: 'finding', artefact: ARTEFACT, component: OPENSSL },
      repository: 'team-a/api',
    });
    expect(form()).toContain('It would suppress 1 finding.');
    expect(form()).toContain('It expires on 2027-01-05 at 00:00 UTC.');
  });

  it('names the record a waiver would cover and every id it stands for, before granting', async () => {
    const fixture = await asking();
    described(fixture);

    await reviewed(fixture);

    expect(form()).toContain(
      'Covers GHSA-2026-aaaa-bbbb, also known as CVE-2026-9999 and CVE-2026-5678.',
    );
  });

  it('asks what a waiver of the whole artefact would suppress when widened to it', async () => {
    const fixture = await asking();
    described(fixture);
    field('Every finding of this advisory in the artefact').click();
    fixture.detectChanges();

    const asked = await reviewed(fixture, 3);

    expect(asked.scope).toEqual({ kind: 'artefact', artefact: ARTEFACT });
    expect(form()).toContain('It would suppress 3 findings.');
  });

  it('says a waiver that would suppress no finding in words, not as a count', async () => {
    const fixture = await asking();
    described(fixture);

    await reviewed(fixture, 0);

    expect(form()).toContain('It would suppress no finding.');
  });

  it('grants the waiver as offered once its consequence is shown', async () => {
    const fixture = await asking();
    described(fixture);
    await reviewed(fixture);

    control('Grant waiver')!.click();
    await settled(fixture);
    const granted = server.expectOne({ method: 'POST', url: GRANT.href });
    granted.flush(IN_FORCE, CREATED);
    await settled(fixture);
    server.expectOne({ method: 'GET', url: REGISTER.href }).flush(register(), OK);
    await settled(fixture);

    expect(granted.request.body).toEqual({
      advisory: 'CVE-2026-9999',
      scope: { kind: 'finding', artefact: ARTEFACT, component: OPENSSL },
      repository: 'team-a/api',
      justification: 'Not reachable',
      expiresAt: '2027-01-05T00:00:00Z',
    });
  });

  /** The regions of the form a screen reader listens to, in reading order. */
  function listening() {
    return Array.from(document.querySelectorAll('[role="dialog"] [role="status"]'));
  }

  function heard(regions: Element[]) {
    return regions.map((region) => region.textContent?.trim().replace(/\s+/g, ' '));
  }

  async function granted(fixture: ComponentFixture<Waivers>) {
    control('Grant waiver')!.click();
    await settled(fixture);
    server.expectOne({ method: 'POST', url: GRANT.href }).flush(IN_FORCE, CREATED);
    await settled(fixture);
    server.expectOne({ method: 'GET', url: REGISTER.href }).flush(register(), OK);
    await settled(fixture);
  }

  it('says what a waiver would suppress where a screen reader was already listening', async () => {
    const fixture = await asking();
    described(fixture);
    const regions = listening();
    expect(heard(regions)).toEqual(['']);

    await reviewed(fixture);

    expect(heard(regions)).toEqual([
      expect.stringMatching(/^It would suppress 1 finding\..*It expires on 2027-01-05/),
    ]);
    expect(regions[0].querySelector('button')).toBeNull();
  });

  it('moves focus from Review to granting, once there is something to grant', async () => {
    const fixture = await asking();
    described(fixture);
    control('Review')!.focus();

    await reviewed(fixture);

    expect(document.activeElement).toBe(control('Grant waiver'));
  });

  it('grants nothing on a key still held from Review', async () => {
    const fixture = await asking();
    described(fixture);
    await reviewed(fixture);
    const held = new KeyboardEvent('keydown', { key: 'Enter', repeat: true, cancelable: true });

    control('Grant waiver')!.dispatchEvent(held);

    expect(held.defaultPrevented).toBe(true);
  });

  it('gives focus back to Review when the waiver is to be changed', async () => {
    const fixture = await asking();
    described(fixture);
    await reviewed(fixture);

    control('Change it')!.click();
    await settled(fixture);

    expect(document.activeElement).toBe(control('Review'));
  });

  it('says a waiver is granted, and closes its form, and moves focus to the page’s heading', async () => {
    const fixture = await asking();
    described(fixture);
    await reviewed(fixture);

    await granted(fixture);

    expect(toasted()).toEqual(['success: Waiver granted.']);
    expect(control('Review')).toBeUndefined();
    expect(document.activeElement).toBe(document.querySelector('h1'));
  });

  it('shows a refused grant in place, with the server’s detail', async () => {
    const fixture = await asking();
    described(fixture);
    await reviewed(fixture);

    control('Grant waiver')!.click();
    await settled(fixture);
    server.expectOne({ method: 'POST', url: GRANT.href }).flush(
      {
        type: 'urn:vauban:problem:waiver-beyond-cap',
        detail: 'A waiver may last 90 days at most.',
        status: 422,
      },
      UNPROCESSABLE,
    );
    await settled(fixture);

    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      'A waiver may last 90 days at most.',
    );
  });

  it('shows a refused review in place, naming the record to waive instead', async () => {
    const fixture = await asking();
    described(fixture);

    control('Review')!.click();
    await settled(fixture);
    server.expectOne({ method: 'POST', url: CONSEQUENCE.href }).flush(
      {
        type: 'urn:vauban:problem:waiver-advisory-shared',
        detail:
          'CVE-2026-9999 is kept under DSA-5800-1, which also stands for CVE-2026-5678. Waive DSA-5800-1 to accept them all.',
        status: 422,
      },
      UNPROCESSABLE,
    );
    await settled(fixture);

    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      'Waive DSA-5800-1 to accept them all.',
    );
  });

  it('names which artefact each Revoke is about, after the word it shows', async () => {
    const OTHER = `sha256:${'b1d6'.repeat(16)}`;
    const twin = {
      ...EXPIRING,
      id: '0190c8f0-0000-7000-8000-0000000000w4',
      scope: { ...EXPIRING.scope, artefact: OTHER },
      revoke: { method: 'DELETE', href: '/api/waivers/0190c8f0-0000-7000-8000-0000000000w4' },
    };
    await opened(register({ waivers: [EXPIRING, twin] }));

    const names = Array.from(document.querySelectorAll('button'))
      .map((button) => button.getAttribute('aria-label') ?? '')
      .filter((name) => name.startsWith('Revoke'));

    expect(names).toEqual([
      `Revoke the waiver of CVE-2026-1234 for ${OPENSSL} in ${ARTEFACT}…`,
      `Revoke the waiver of CVE-2026-1234 for ${OPENSSL} in ${OTHER}…`,
    ]);
  });

  const REVOKE = `Revoke the waiver of CVE-2026-5678 for every finding in ${ARTEFACT}…`;

  it('asks before revoking a waiver, saying what it covers may then be refused', async () => {
    const fixture = await opened();

    control(REVOKE)!.click();
    await settled(fixture);

    const asked = document.querySelector('[role="dialog"]')?.textContent;
    expect(asked).toContain(`Revoke the waiver of CVE-2026-5678 for every finding in ${ARTEFACT}?`);
    expect(asked).toContain('may then be refused');
  });

  it('leaves the waiver in force when revoking it is cancelled', async () => {
    const fixture = await opened();

    control(REVOKE)!.click();
    await settled(fixture);
    control('Cancel')!.click();
    await settled(fixture);

    server.expectNone({ method: 'DELETE', url: IN_FORCE.revoke.href });
    expect(toasted()).toEqual([]);
  });

  it('says over the page why a waiver could not be revoked', async () => {
    const fixture = await opened();

    control(REVOKE)!.click();
    await settled(fixture);
    control('Revoke waiver')!.click();
    await settled(fixture);
    server
      .expectOne({ method: 'DELETE', url: IN_FORCE.revoke.href })
      .flush(
        { type: 'about:blank', detail: 'You may not waive here.', status: 403 },
        { status: 403, statusText: 'Forbidden' },
      );
    await settled(fixture);

    expect(toasted()).toEqual([
      'error: Could not revoke the waiver of CVE-2026-5678. You may not waive here.',
    ]);
  });

  it('says on a waiver’s Revoke… that its revocation waits, and asks nothing again meanwhile', async () => {
    const fixture = await opened();

    control(REVOKE)!.click();
    await settled(fixture);
    control('Revoke waiver')!.click();
    await settled(fixture);
    pressWhileBusy(control(REVOKE));
    await settled(fixture);

    expect(control('Revoke waiver')).toBeUndefined();
    server.expectOne({ method: 'DELETE', url: IN_FORCE.revoke.href }).flush(null, NO_CONTENT);
    await settled(fixture);
  });

  it('revokes a waiver as offered', async () => {
    const fixture = await opened();

    control(REVOKE)!.click();
    await settled(fixture);
    control('Revoke waiver')!.click();
    await settled(fixture);
    server.expectOne({ method: 'DELETE', url: IN_FORCE.revoke.href }).flush(null, NO_CONTENT);
    await settled(fixture);

    expect(listed()).toEqual([expect.stringContaining('CVE-2026-1234')]);
    expect(control('In force (1)')).toBeDefined();
    expect(control('Ended (2)')).toBeDefined();
  });

  const NEXT_IN_FORCE = {
    ...IN_FORCE,
    id: '0190c8f0-0000-7000-8000-0000000000w5',
    advisory: 'CVE-2026-9012',
    revoke: { method: 'DELETE', href: '/api/waivers/0190c8f0-0000-7000-8000-0000000000w5' },
  };
  /** Revokes the waiver of CVE-2026-5678. */
  async function revoked(fixture: ComponentFixture<Waivers>) {
    control(REVOKE)!.click();
    await settled(fixture);
    control('Revoke waiver')!.click();
    await settled(fixture);
    server.expectOne({ method: 'DELETE', url: IN_FORCE.revoke.href }).flush(null, NO_CONTENT);
    await settled(fixture);
  }

  it('says that a waiver is revoked, with focus on the next one’s Revoke…', async () => {
    const fixture = await opened(register({ waivers: [EXPIRING, IN_FORCE, NEXT_IN_FORCE] }));

    await revoked(fixture);

    expect(toasted()).toEqual(['success: The waiver of CVE-2026-5678 is revoked.']);
    expect(document.activeElement?.getAttribute('aria-label')).toBe(
      `Revoke the waiver of CVE-2026-9012 for every finding in ${ARTEFACT}…`,
    );
  });

  it('moves focus to the page’s heading once the last waiver listed is revoked', async () => {
    const fixture = await opened(register({ waivers: [EXPIRING, IN_FORCE] }));

    await revoked(fixture);

    expect(document.activeElement).toBe(document.querySelector('h1'));
  });

  it('says the waiver register cannot be read for now when the home cannot be read', async () => {
    const unreading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush(null, { status: 502, statusText: 'Bad Gateway' });
    await unreading;
    const fixture = TestBed.createComponent(Waivers);
    fixture.detectChanges();
    await settled(fixture);

    expect([
      document.querySelector('[role="alert"]')?.textContent?.trim(),
      text(fixture).includes('This install keeps no waiver register.'),
    ]).toEqual(['The waiver register is unavailable for now. Try again in a moment.', false]);
  });
});
