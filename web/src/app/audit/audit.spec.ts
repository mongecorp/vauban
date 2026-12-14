import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ActivatedRoute, convertToParamMap } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { Audit } from './audit';
import { AuditRecords, NO_FILTERS } from './audit-record.service';

const AUDIT = { method: 'GET', href: '/api/audit' };

const OK = { status: 200, statusText: 'OK' };
const FORBIDDEN = { status: 403, statusText: 'Forbidden' };

const SAM = { id: '0190c8f0-0000-7000-8000-000000000001', name: 'sam' };
const GONE = { id: '0190c8f0-0000-7000-8000-0000000000ff', name: null };

const DELETED = {
  id: '0190c8f0-0000-7000-8000-0000000000a1',
  recordedAt: '2026-12-07T10:31:26.123456Z',
  actor: SAM,
  authority: SAM,
  delegation: [],
  token: { id: '0190c8f0-0000-7000-8000-0000000000c1', name: 'ci-release' },
  action: 'write',
  event: 'manifest_deleted',
  outcome: 'permitted',
  repository: { id: '0190c8f0-0000-7000-8000-0000000000b1', name: 'team-a/api' },
  artefact: null,
  principal: null,
  waiver: null,
  decisionReference: null,
};

const REFUSED = {
  ...DELETED,
  id: '0190c8f0-0000-7000-8000-0000000000a2',
  recordedAt: '2026-12-06T09:00:00Z',
  actor: GONE,
  authority: GONE,
  token: null,
  event: 'tag_move_refused',
  outcome: 'denied',
  decisionReference: 'vd_7Kq2',
};

const EXPORT = { method: 'GET', href: '/api/audit/export' };
const NEXT = { method: 'GET', href: '/api/audit?after=eyJh' };

function page(overrides: object = {}) {
  return { records: [DELETED], next: null, export: EXPORT, ...overrides };
}

describe('Audit', () => {
  let server: HttpTestingController;
  let route: { snapshot: { queryParamMap: ReturnType<typeof convertToParamMap> } };

  beforeEach(() => {
    route = { snapshot: { queryParamMap: convertToParamMap({}) } };
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: ActivatedRoute, useValue: route },
      ],
    });
    server = TestBed.inject(HttpTestingController);
  });

  afterEach(() => server.verify());

  async function opened(answer: object = page(), home: object = { audit: AUDIT }) {
    const fixture = TestBed.createComponent(Audit);
    fixture.detectChanges();
    server.expectOne('/api').flush({ affordances: home }, OK);
    await settled(fixture);
    if ('audit' in home) {
      server.expectOne({ method: 'GET', url: AUDIT.href }).flush(answer, OK);
      await settled(fixture);
    }
    return fixture;
  }

  async function settled(fixture: ComponentFixture<Audit>) {
    await new Promise((answered) => setTimeout(answered));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  function text(fixture: ComponentFixture<Audit>) {
    return (fixture.nativeElement as HTMLElement).textContent?.replace(/\s+/g, ' ') ?? '';
  }

  function rows() {
    return Array.from(document.querySelectorAll('tbody tr')).map(
      (row) => row.textContent?.replace(/\s+/g, ' ').trim() ?? '',
    );
  }

  function control(name: string) {
    return Array.from(document.querySelectorAll<HTMLButtonElement>('button')).find(
      (button) => button.textContent?.trim() === name,
    );
  }

  function field(label: string) {
    const labelled = Array.from(document.querySelectorAll('label')).find(
      (candidate) => candidate.textContent?.trim() === label,
    );
    return document.getElementById(labelled!.htmlFor) as HTMLInputElement & HTMLSelectElement;
  }

  function type(label: string, value: string) {
    const typed = field(label);
    typed.value = value;
    typed.dispatchEvent(new Event('input'));
    typed.dispatchEvent(new Event('change'));
  }

  it('lists the record through the link the home offers, each reference by its name now', async () => {
    await opened();

    expect(rows()).toEqual([
      expect.stringMatching(
        /2026-12-07 10:31:26 UTC.*sam.*through token ci-release.*write.*manifest_deleted.*team-a\/api.*Permitted/,
      ),
    ]);
  });

  it('marks a reference that no longer carries a name, rather than hiding it', async () => {
    await opened(page({ records: [REFUSED] }));

    expect(rows()[0]).toContain(`no longer named · ${GONE.id}`);
  });

  it('says how each record ended in words, and names the decision behind a refusal', async () => {
    await opened(page({ records: [REFUSED] }));

    expect(rows()[0]).toContain('Denied');
    expect(rows()[0]).toContain('vd_7Kq2');
  });

  it('opens narrowed to the filters a link carries', async () => {
    route.snapshot.queryParamMap = convertToParamMap({ action: 'promote' });
    const fixture = TestBed.createComponent(Audit);
    fixture.detectChanges();
    server.expectOne('/api').flush({ affordances: { audit: AUDIT } }, OK);
    await settled(fixture);

    server.expectOne({ method: 'GET', url: `${AUDIT.href}?action=promote` }).flush(page(), OK);
    await settled(fixture);
    expect(text(fixture)).toContain('Showing records action promote, newest first.');
  });

  it('states that every record is shown, newest first, when nothing narrows it', async () => {
    const fixture = await opened();

    expect(text(fixture)).toContain('Showing every record, newest first.');
  });

  it('narrows the record to the filters chosen, and states them', async () => {
    const fixture = await opened();
    type('Actor', 'sam');
    type('Outcome', 'denied');
    control('Filter')!.click();
    await settled(fixture);

    const asked = server.expectOne((request) => request.url === AUDIT.href);
    expect(asked.request.params.get('actor')).toBe('sam');
    expect(asked.request.params.get('outcome')).toBe('denied');
    expect(asked.request.params.has('target')).toBe(false);
    asked.flush(page({ records: [REFUSED] }), OK);
    await settled(fixture);
    expect(text(fixture)).toContain('Showing records by sam, denied, newest first.');
  });

  it('shows only the filtered records when the first read answers after the filter', async () => {
    const fixture = TestBed.createComponent(Audit);
    fixture.detectChanges();
    server.expectOne('/api').flush({ affordances: { audit: AUDIT } }, OK);
    await settled(fixture);
    const first = server.expectOne(
      (request) => request.url === AUDIT.href && !request.params.has('actor'),
    );
    type('Actor', 'sam');
    control('Filter')!.click();
    await settled(fixture);

    server
      .expectOne((request) => request.params.get('actor') === 'sam')
      .flush(page({ records: [REFUSED] }), OK);
    await settled(fixture);
    first.flush(page(), OK);
    await settled(fixture);

    expect(rows()).toEqual([expect.stringContaining('tag_move_refused')]);
  });

  it('keeps a filter chosen while the record was still loading, whatever order the answers arrive in', async () => {
    const homeLoaded = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances: { audit: AUDIT } }, OK);
    await homeLoaded;
    const fixture = TestBed.createComponent(Audit);
    const records = fixture.debugElement.injector.get(AuditRecords);
    fixture.detectChanges();

    const filtering = records.filter({ ...NO_FILTERS, actor: 'sam' });
    for (let round = 0; round < 3; round += 1) {
      await new Promise((answered) => setTimeout(answered));
      for (const home of server.match('/api')) {
        home.flush({ affordances: { audit: AUDIT } }, OK);
      }
      for (const filtered of server.match((request) => request.params.get('actor') === 'sam')) {
        filtered.flush(page({ records: [REFUSED] }), OK);
      }
      await new Promise((answered) => setTimeout(answered));
      for (const whole of server.match((request) => request.url === AUDIT.href)) {
        whole.flush(page(), OK);
      }
    }
    await filtering;
    await settled(fixture);

    expect(records.filters().actor).toBe('sam');
    expect(rows()).toEqual([expect.stringContaining('tag_move_refused')]);
  });

  it('follows the older page the server offered, below the records already shown', async () => {
    const fixture = await opened(page({ next: NEXT }));
    control('Show older records')!.click();
    await settled(fixture);
    server.expectOne({ method: 'GET', url: NEXT.href }).flush(page({ records: [REFUSED] }), OK);
    await settled(fixture);

    expect(rows()).toHaveLength(2);
    expect(control('Show older records')).toBeUndefined();
  });

  it('offers the export the server named for these filters', async () => {
    await opened();

    const link = Array.from(document.querySelectorAll('a')).find(
      (anchor) => anchor.textContent?.trim() === 'Export as CSV',
    );
    expect(link?.getAttribute('href')).toBe(EXPORT.href);
  });

  it('says what fills an empty record, rather than showing an empty table', async () => {
    const fixture = await opened(page({ records: [] }));

    expect(rows()).toEqual([]);
    expect(text(fixture)).toContain('No record matches these filters.');
  });

  it('shows the server’s refusal in place when the caller may not read the record', async () => {
    const fixture = TestBed.createComponent(Audit);
    fixture.detectChanges();
    server.expectOne('/api').flush({ affordances: { audit: AUDIT } }, OK);
    await settled(fixture);
    server.expectOne({ method: 'GET', url: AUDIT.href }).flush(
      {
        type: 'https://vauban.dev/problems/not-administrator',
        detail: 'Only an install administrator may read the audit record.',
        status: 403,
      },
      FORBIDDEN,
    );
    await settled(fixture);

    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      'Only an install administrator may read the audit record.',
    );
    expect(document.querySelector('table')).toBeNull();
  });

  it('says the install keeps no audit record here when the home offers none', async () => {
    const fixture = await opened(page(), {});

    expect(text(fixture)).toContain('This install serves no audit record.');
  });
});
