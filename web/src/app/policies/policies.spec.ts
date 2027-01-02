import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { Clipboard } from '@angular/cdk/clipboard';
import { ApiHome } from '@core/api-home/api-home';
import { Policies } from './policies';
import { dismissToasts, toasted } from '@core/toasts/toasts.testing';
import { pressWhileBusy } from '@shared/sending.testing';

const POLICY = { method: 'GET', href: '/api/policy' };
const PREVIEW = { method: 'POST', href: '/api/policy-previews' };
const SAVE = { method: 'PUT', href: '/api/policy' };
const PREVIEWED = { method: 'GET', href: '/api/policy-previews/0193-preview' };

const WORST_FINDINGS = {
  id: 'worst-findings',
  kind: 'severity_threshold',
  parameters: [{ name: 'minimum', value: 'critical' }],
  authorName: 'bob',
  modifiedAt: '2026-12-01T09:00:00Z',
  disabledFor: ['staging/app'],
};

const SIGNED = {
  id: 'signed',
  kind: 'signature_required',
  parameters: [],
  authorName: 'alice',
  modifiedAt: '2026-12-09T10:00:00Z',
  disabledFor: [],
};

const TEXT = '[[rules]]\nid = "worst-findings"\n';
const DRAFT = '[[rules]]\nid = "signed"\n';

function policy(overrides: object = {}) {
  return {
    version: 3,
    rules: [WORST_FINDINGS],
    text: TEXT,
    affordances: { preview: PREVIEW, save: SAVE },
    ...overrides,
  };
}

function impact(overrides: object = {}) {
  return {
    advisorySet: 42,
    judged: 20,
    refused: 4,
    refusedByRule: [{ rule: 'signed', artefacts: 4 }],
    servedUnevaluated: 2,
    pulledRecently: 1,
    released: 2,
    neither: 1,
    refusedByRepository: [{ repository: 'released/app', artefacts: 4 }],
    rules: [SIGNED],
    undeclaredRepositories: [],
    isComplete: true,
    isSuperseded: false,
    isStalled: false,
    holdsComments: false,
    links: { self: PREVIEWED },
    ...overrides,
  };
}

const OK = { status: 200, statusText: 'OK' };

describe('Policies', () => {
  let server: HttpTestingController;

  beforeEach(() => dismissToasts());

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    });
    server = TestBed.inject(HttpTestingController);
    const loading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush({ affordances: { policy: POLICY } });
    await loading;
  });

  afterEach(() => server.verify());

  async function settled(fixture: ComponentFixture<Policies>) {
    if (vi.isFakeTimers()) {
      await vi.advanceTimersByTimeAsync(0);
    } else {
      await new Promise((answered) => setTimeout(answered));
    }
    await fixture.whenStable();
    fixture.detectChanges();
  }

  async function opened(answer: object = policy(), previewedFor?: string) {
    const fixture = TestBed.createComponent(Policies);
    fixture.componentRef.setInput('for', previewedFor);
    fixture.detectChanges();
    server.expectOne({ method: 'GET', url: POLICY.href }).flush(answer, OK);
    await settled(fixture);
    return fixture;
  }

  function page(fixture: ComponentFixture<Policies>): string {
    return ((fixture.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
  }

  function textPane(fixture: ComponentFixture<Policies>): HTMLTextAreaElement {
    return (fixture.nativeElement as HTMLElement).querySelector('textarea') as HTMLTextAreaElement;
  }

  function button(name: string): HTMLButtonElement | undefined {
    return Array.from(document.querySelectorAll('button')).find(
      (candidate) => candidate.textContent?.trim() === name,
    );
  }

  function dialog(): string {
    return (document.querySelector('[role="dialog"]')?.textContent ?? '').replace(/\s+/g, ' ');
  }

  const NO_RULE_ON_VULNERABILITIES = 'No rule in force refuses an artefact for its vulnerabilities';

  it('says no rule in force refuses a vulnerable artefact, with a rule to copy that does', async () => {
    const written = vi.spyOn(TestBed.inject(Clipboard), 'copy').mockReturnValue(true);
    const fixture = await opened(policy({ rules: [SIGNED] }));

    expect(page(fixture)).toContain(NO_RULE_ON_VULNERABILITIES);

    button('Copy the rule')?.click();

    expect(written).toHaveBeenCalledWith(
      '[[rules]]\nid = "no-critical"\nrule = { kind = "severity_threshold", minimum = "critical" }',
    );
  });

  it.each(['severity_threshold', 'score_threshold', 'fix_available'])(
    'says nothing of vulnerabilities once a %s rule is in force',
    async (kind) => {
      const fixture = await opened(policy({ rules: [SIGNED, { ...WORST_FINDINGS, kind }] }));

      expect(page(fixture)).not.toContain(NO_RULE_ON_VULNERABILITIES);
    },
  );

  it('offers no rule to copy to someone who cannot change the policy', async () => {
    const fixture = await opened(policy({ rules: [SIGNED], affordances: {} }));

    expect(page(fixture)).toContain(NO_RULE_ON_VULNERABILITIES);
    expect(button('Copy the rule')).toBeUndefined();
  });

  async function drafted(fixture: ComponentFixture<Policies>, answer: object = impact()) {
    const pane = textPane(fixture);
    pane.value = DRAFT;
    pane.dispatchEvent(new Event('input'));
    fixture.detectChanges();
    button('Save…')?.click();
    const previewed = server.expectOne({ method: 'POST', url: PREVIEW.href });
    previewed.flush(answer, OK);
    await settled(fixture);
    return previewed;
  }

  it('names the one repository a rule in force is disabled for and nobody declared', async () => {
    const fixture = await opened(policy({ undeclaredRepositories: ['relased'] }));

    expect(page(fixture)).toContain(
      'No repository is declared as relased, so disabling rules for it changes nothing yet.',
    );
  });

  it('names every repository rules in force are disabled for and nobody declared', async () => {
    const fixture = await opened(policy({ undeclaredRepositories: ['relased', 'sandbx'] }));

    expect(page(fixture)).toContain(
      'No repository is declared as relased or sandbx, so disabling rules for them changes nothing yet.',
    );
  });

  it('says nothing of undeclared repositories to a reader who is told of none', async () => {
    const fixture = await opened(policy({ affordances: {} }));

    expect(page(fixture)).not.toContain('No repository is declared as');
  });

  it('names a repository nobody declared before the draft is saved, and still offers to save', async () => {
    const fixture = await opened();
    await drafted(fixture, impact({ undeclaredRepositories: ['relased'] }));

    expect(dialog()).toContain(
      'No repository is declared as relased, so disabling rules for it changes nothing yet.',
    );
    expect(button('Save policy')?.disabled).toBe(false);
  });

  it('leads back to the enforcement preview of the repository it was reached from', async () => {
    const fixture = await opened(policy(), 'released/app');

    const back = (fixture.nativeElement as HTMLElement).querySelector('a');
    expect(back?.textContent?.trim()).toBe('Back to the enforcement preview of released/app');
    expect(back?.getAttribute('href')).toBe('/repositories/released/app?preview=enforcement');
  });

  it('leads back to no preview when reached from none', async () => {
    const fixture = await opened();

    expect((fixture.nativeElement as HTMLElement).querySelector('a')).toBeNull();
  });

  it('reads the policy in force through the link the home offers', async () => {
    const fixture = await opened();

    expect(textPane(fixture).value).toBe(TEXT);
  });

  it('lists each rule with what it asks and who last changed it', async () => {
    const fixture = await opened();

    expect(page(fixture)).toContain('worst-findings');
    expect(page(fixture)).toContain('severity_threshold');
    expect(page(fixture)).toContain('minimum: critical');
    expect(page(fixture)).toContain('Last changed by bob on 2026-12-01 09:00 UTC');
    expect(page(fixture)).toContain('Not inherited by staging/app');
  });

  it('names who last changed a rule by the name they sign in with, never their id', async () => {
    const fixture = await opened();

    expect(page(fixture)).not.toContain('01a263f8-4343-7407-b44e-3b6f6a39c127');
  });

  it('says a rule was last changed by a removed principal when no name answers for its author', async () => {
    const fixture = await opened(policy({ rules: [{ ...WORST_FINDINGS, authorName: undefined }] }));

    expect(page(fixture)).toContain('Last changed by a removed principal on 2026-12-01 09:00 UTC');
    expect(page(fixture)).not.toContain('01a263f8-4343-7407-b44e-3b6f6a39c127');
  });

  it('offers no saving to a person who may not set policy', async () => {
    const fixture = await opened(policy({ affordances: {} }));

    expect(button('Save…')).toBeUndefined();
    expect(textPane(fixture).readOnly).toBe(true);
  });

  it('releases focus from the text pane on Escape', async () => {
    const fixture = await opened();
    const pane = textPane(fixture);
    pane.focus();

    pane.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));

    expect(document.activeElement).not.toBe(pane);
  });

  it('shows what the draft would refuse before saving it, not a typed confirmation', async () => {
    const fixture = await opened();

    const previewed = await drafted(fixture);

    expect(previewed.request.body).toBe(DRAFT);
    expect(dialog()).toContain('This draft would refuse 4 of the 20 artefacts held');
    expect(dialog()).toContain('released/app: 4');
    expect(dialog()).toContain('signed: 4');
    expect(dialog()).toContain(
      '2 could not be judged and would still be served, as a pull is when policy cannot judge it',
    );
    expect(document.querySelector('[role="dialog"] input')).toBeNull();
  });

  it('counts what the draft would refuse in repositories its reader may not read, naming none', async () => {
    const fixture = await opened();

    await drafted(
      fixture,
      impact({
        refusedByRepository: [],
        refusedElsewhere: { repositories: 2, artefacts: 3 },
      }),
    );

    expect(dialog()).toContain('3 refused in 2 repositories you may not read');
  });

  it('counts one refused in one repository its reader may not read, in the singular', async () => {
    const fixture = await opened();

    await drafted(
      fixture,
      impact({
        refusedByRepository: [],
        refusedElsewhere: { repositories: 1, artefacts: 1 },
      }),
    );

    expect(dialog()).toContain('1 refused in 1 repository you may not read');
  });

  it('shows the draft’s rules as the server reads them', async () => {
    const fixture = await opened();

    await drafted(fixture);

    expect(page(fixture)).toContain('signed');
    expect(page(fixture)).toContain('Last changed by alice on 2026-12-09 10:00 UTC');
  });

  it('saves the draft over the version it was read at, then reads the policy again', async () => {
    const fixture = await opened();
    await drafted(fixture);

    button('Save policy')?.click();
    const saved = server.expectOne({ method: 'PUT', url: SAVE.href });
    saved.flush(null, { status: 204, statusText: 'No Content' });
    await settled(fixture);
    server
      .expectOne({ method: 'GET', url: POLICY.href })
      .flush(policy({ version: 4, rules: [SIGNED], text: DRAFT }), OK);
    await settled(fixture);

    expect(saved.request.body).toBe(DRAFT);
    expect(saved.request.headers.get('If-Match')).toBe('"3"');
    expect(textPane(fixture).value).toBe(DRAFT);
  });

  it('sends the save once while it waits, and says so on its button', async () => {
    const fixture = await opened();
    await drafted(fixture);

    button('Save policy')?.click();
    await settled(fixture);
    pressWhileBusy(button('Save policy'));
    server
      .expectOne({ method: 'PUT', url: SAVE.href })
      .flush(null, { status: 502, statusText: 'Bad Gateway' });
    await settled(fixture);

    expect(button('Save policy')?.hasAttribute('aria-busy')).toBe(false);
  });

  it('asks what the draft would refuse once while it waits, and says so on Save…', async () => {
    const fixture = await opened();

    button('Save…')?.click();
    await settled(fixture);
    pressWhileBusy(button('Save…'));
    server
      .expectOne({ method: PREVIEW.method, url: PREVIEW.href })
      .flush(null, { status: 502, statusText: 'Bad Gateway' });
    await settled(fixture);

    expect(button('Save…')?.hasAttribute('aria-busy')).toBe(false);
  });

  it('announces once that the policy is saved, with the version now in force', async () => {
    const fixture = await opened();
    await drafted(fixture);

    button('Save policy')?.click();
    server
      .expectOne({ method: 'PUT', url: SAVE.href })
      .flush(null, { status: 204, statusText: 'No Content' });
    await settled(fixture);
    server
      .expectOne({ method: 'GET', url: POLICY.href })
      .flush(policy({ version: 4, rules: [SIGNED], text: DRAFT }), OK);
    await settled(fixture);

    expect(toasted()).toEqual(['success: Policy saved: version 4 in force.']);
  });

  it('says once that a draft changing nothing leaves the version in force, with focus on Save…', async () => {
    const fixture = await opened();
    await drafted(fixture);

    button('Save policy')?.click();
    server.expectOne({ method: 'PUT', url: SAVE.href }).flush({ version: 3 }, OK);
    await settled(fixture);
    server.expectOne({ method: 'GET', url: POLICY.href }).flush(policy(), OK);
    await settled(fixture);

    expect(toasted()).toEqual(['success: Nothing to save: version 3 stays in force.']);
    expect(document.activeElement?.textContent?.trim()).toBe('Save…');
  });

  it('says in the save dialog that a draft’s comments are not kept', async () => {
    const fixture = await opened();

    await drafted(fixture, impact({ holdsComments: true }));

    expect(dialog()).toContain('Comments are not kept: a saved policy holds its rules only.');
  });

  it('says nothing of comments in the save dialog when the draft holds none', async () => {
    const fixture = await opened();

    await drafted(fixture);

    expect(dialog()).not.toContain('Comments are not kept');
  });

  it('says the policy is saved without naming a version when it cannot be read again', async () => {
    const fixture = await opened();
    await drafted(fixture);

    button('Save policy')?.click();
    server
      .expectOne({ method: 'PUT', url: SAVE.href })
      .flush(null, { status: 204, statusText: 'No Content' });
    await settled(fixture);
    server
      .expectOne({ method: 'GET', url: POLICY.href })
      .flush(null, { status: 502, statusText: 'Bad Gateway' });
    await settled(fixture);

    expect(toasted()).toEqual(['success: Policy saved.']);
  });

  it('says so when the policy changed since the draft was read', async () => {
    const fixture = await opened();
    await drafted(fixture);

    button('Save policy')?.click();
    server.expectOne({ method: 'PUT', url: SAVE.href }).flush(
      {
        type: 'urn:vauban:problem:policy-changed-meanwhile',
        detail: 'The policy changed since this draft was read; read it again.',
        status: 412,
      },
      { status: 412, statusText: 'Precondition Failed' },
    );
    await settled(fixture);

    expect(dialog()).toContain('The policy changed since this draft was read; read it again.');
  });

  it('says why a draft that is not a policy cannot be previewed', async () => {
    const fixture = await opened();
    const pane = textPane(fixture);
    pane.value = 'rules = 3';
    pane.dispatchEvent(new Event('input'));
    fixture.detectChanges();

    button('Save…')?.click();
    server.expectOne({ method: 'POST', url: PREVIEW.href }).flush(
      {
        type: 'urn:vauban:problem:policy-unreadable',
        detail: 'The draft is not a policy Vauban can read.',
        status: 422,
      },
      { status: 422, statusText: 'Unprocessable Entity' },
    );
    await settled(fixture);

    expect(page(fixture)).toContain('The draft is not a policy Vauban can read.');
  });

  async function refusedDraft(fixture: ComponentFixture<Policies>) {
    const pane = textPane(fixture);
    pane.value = 'rules = 3';
    pane.dispatchEvent(new Event('input'));
    fixture.detectChanges();
    button('Save…')?.click();
    server.expectOne({ method: 'POST', url: PREVIEW.href }).flush(
      {
        type: 'urn:vauban:problem:policy-unreadable',
        detail: 'The draft is not a policy Vauban can read.',
        status: 422,
      },
      { status: 422, statusText: 'Unprocessable Entity' },
    );
    await settled(fixture);
  }

  it('says why a draft cannot be read right under its text, keeping the text as typed', async () => {
    const fixture = await opened();

    await refusedDraft(fixture);

    const pane = textPane(fixture);
    const refusal = (fixture.nativeElement as HTMLElement).querySelector('[role="alert"]');
    expect(pane.compareDocumentPosition(refusal!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(pane.parentElement?.contains(refusal)).toBe(true);
    expect(pane.value).toBe('rules = 3');
  });

  it('says the rules shown are the version in force while the draft cannot be read', async () => {
    const fixture = await opened();

    await refusedDraft(fixture);

    expect(page(fixture)).toContain(
      'The rules shown are the version in force. Your text is kept as typed.',
    );
  });

  it('says only the install’s administrator can change the policy when it may not be set', async () => {
    const fixture = await opened(policy({ affordances: {} }));

    expect(page(fixture)).toContain(
      'Read-only: only the install’s administrator can change the policy.',
    );
  });

  it('fills a read-only text pane as read-only, not only by a missing button', async () => {
    const fixture = await opened(policy({ affordances: {} }));

    expect(textPane(fixture).classList).toContain('bg-muted');
  });

  it('copies the text pane as it reads, and says so', async () => {
    const fixture = await opened();
    const copy = vi.spyOn(TestBed.inject(Clipboard), 'copy').mockReturnValue(true);
    const pane = textPane(fixture);
    pane.value = DRAFT;
    pane.dispatchEvent(new Event('input'));
    fixture.detectChanges();

    button('Copy the policy')?.click();
    await settled(fixture);

    expect(copy).toHaveBeenCalledWith(DRAFT);
    expect(page(fixture)).toContain('Copied the policy.');
  });

  it('offers to copy the policy to a person who may not set it', async () => {
    await opened(policy({ affordances: {} }));

    expect(button('Copy the policy')).toBeDefined();
  });
  describe('while the preview is still judged', () => {
    const JUDGING = impact({
      judged: 0,
      refused: 0,
      refusedByRule: [],
      refusedByRepository: [],
      isComplete: false,
    });

    beforeEach(() => vi.useFakeTimers());

    afterEach(() => vi.useRealTimers());

    async function reread(fixture: ComponentFixture<Policies>, answer: object) {
      await vi.advanceTimersByTimeAsync(1_000);
      server.expectOne({ method: 'GET', url: PREVIEWED.href }).flush(answer, OK);
      await settled(fixture);
    }

    it('says the counts are of what is judged so far, and that judging goes on', async () => {
      const fixture = await opened();

      await drafted(fixture, JUDGING);

      expect(dialog()).toContain('So far, this draft would refuse 0 of the 0 artefacts judged');
      expect(document.querySelector('[role="dialog"] [role="status"]')?.textContent).toContain(
        'Still judging what the repositories hold; the counts refine as it goes.',
      );
    });

    it('refines the counts in place from the preview’s own address', async () => {
      const fixture = await opened();
      await drafted(fixture, JUDGING);

      await reread(fixture, impact({ judged: 10, refused: 2, isComplete: false }));

      expect(dialog()).toContain('So far, this draft would refuse 2 of the 10 artefacts judged');
    });

    it('reads the preview no more once it is complete', async () => {
      const fixture = await opened();
      await drafted(fixture, JUDGING);
      await reread(fixture, impact());

      await vi.advanceTimersByTimeAsync(5_000);

      expect(dialog()).toContain('This draft would refuse 4 of the 20 artefacts held');
      server.expectNone({ method: 'GET', url: PREVIEWED.href });
    });

    it('says the counts stopped where they are once another preview starts', async () => {
      const fixture = await opened();
      await drafted(fixture, JUDGING);

      await reread(fixture, impact({ judged: 10, isComplete: false, isSuperseded: true }));
      await vi.advanceTimersByTimeAsync(5_000);

      expect(document.querySelector('[role="dialog"] [role="status"]')?.textContent).toContain(
        'These counts stopped where they are: another preview started.',
      );
      server.expectNone({ method: 'GET', url: PREVIEWED.href });
    });

    it('says the counts have not moved once a minute passes without a page, and reads them more slowly', async () => {
      const fixture = await opened();
      await drafted(fixture, JUDGING);

      await reread(fixture, impact({ judged: 10, refused: 2, isComplete: false, isStalled: true }));
      await vi.advanceTimersByTimeAsync(5_000);
      server.expectNone({ method: 'GET', url: PREVIEWED.href });
      await vi.advanceTimersByTimeAsync(10_000);

      const status = document.querySelector('[role="dialog"] [role="status"]')?.textContent ?? '';
      expect(dialog()).toContain('So far, this draft would refuse 2 of the 10 artefacts judged');
      expect(status).toContain(
        'These counts have not moved for a minute. They refine again if counting resumes.',
      );
      expect(status).not.toContain('Still judging');
      server.expectOne({ method: 'GET', url: PREVIEWED.href }).flush(impact(), OK);
      await settled(fixture);
    });

    it('refines the counts again once a stalled preview moves on', async () => {
      const fixture = await opened();
      await drafted(fixture, JUDGING);
      await reread(fixture, impact({ judged: 10, refused: 2, isComplete: false, isStalled: true }));

      await vi.advanceTimersByTimeAsync(15_000);
      server
        .expectOne({ method: 'GET', url: PREVIEWED.href })
        .flush(impact({ judged: 30, refused: 5, isComplete: false }), OK);
      await settled(fixture);

      const status = document.querySelector('[role="dialog"] [role="status"]')?.textContent ?? '';
      expect(dialog()).toContain('So far, this draft would refuse 5 of the 30 artefacts judged');
      expect(status).toContain('Still judging what the repositories hold');
      await reread(fixture, impact());
    });

    it('says in one change to its region that the counts have stalled, so it is announced once', async () => {
      const fixture = await opened();
      await drafted(fixture, JUDGING);
      const region = document.querySelector('[role="dialog"] [role="status"]')!;
      const changes: MutationRecord[] = [];
      const observer = new MutationObserver((records) => changes.push(...records));
      observer.observe(region, { childList: true, subtree: true, characterData: true });

      await reread(fixture, impact({ judged: 10, refused: 2, isComplete: false, isStalled: true }));
      changes.push(...observer.takeRecords());
      observer.disconnect();

      expect(changes).toHaveLength(1);
      server.expectNone({ method: 'GET', url: PREVIEWED.href });
      await vi.advanceTimersByTimeAsync(15_000);
      server.expectOne({ method: 'GET', url: PREVIEWED.href }).flush(impact(), OK);
      await settled(fixture);
    });

    it('leaves its region unchanged while the counts refine and judging goes on', async () => {
      const fixture = await opened();
      await drafted(fixture, JUDGING);
      const region = document.querySelector('[role="dialog"] [role="status"]')!;
      const changes: MutationRecord[] = [];
      const observer = new MutationObserver((records) => changes.push(...records));
      observer.observe(region, { childList: true, subtree: true, characterData: true });

      await reread(fixture, impact({ judged: 10, refused: 2, isComplete: false }));
      changes.push(...observer.takeRecords());
      observer.disconnect();

      expect(changes).toHaveLength(0);
      await reread(fixture, impact());
    });

    it('keeps the draft open to adjusting while the counts refine', async () => {
      const fixture = await opened();
      await drafted(fixture, JUDGING);

      button('Cancel')?.click();
      await settled(fixture);

      expect(button('Cancel')).toBeUndefined();
      expect(textPane(fixture).readOnly).toBe(false);
    });

    it('reads the preview no more once the screen is left', async () => {
      const fixture = await opened();
      await drafted(fixture, JUDGING);

      fixture.destroy();
      await vi.advanceTimersByTimeAsync(5_000);

      server.expectNone({ method: 'GET', url: PREVIEWED.href });
    });

    it('reads the preview no more once its dialog is cancelled', async () => {
      const fixture = await opened();
      await drafted(fixture, JUDGING);

      button('Cancel')?.click();
      await vi.advanceTimersByTimeAsync(5_000);

      server.expectNone({ method: 'GET', url: PREVIEWED.href });
    });

    it('keeps the counts so far and says they stopped when the preview cannot be read again', async () => {
      const fixture = await opened();
      await drafted(fixture, JUDGING);
      await reread(fixture, impact({ judged: 10, refused: 2, isComplete: false }));

      await vi.advanceTimersByTimeAsync(1_000);
      server.expectOne({ method: 'GET', url: PREVIEWED.href }).flush(
        {
          type: 'urn:vauban:problem:policy-preview-unavailable',
          detail: 'The draft cannot be previewed for now.',
          status: 503,
        },
        { status: 503, statusText: 'Service Unavailable' },
      );
      await settled(fixture);

      const status = document.querySelector('[role="dialog"] [role="status"]')?.textContent ?? '';
      expect(dialog()).toContain('So far, this draft would refuse 2 of the 10 artefacts judged');
      expect(status).toContain(
        'These counts stopped where they are: The draft cannot be previewed for now.',
      );
      expect(status).not.toContain('Still judging');
      expect(document.querySelector('[role="dialog"] [role="alert"]')).toBeNull();
    });
  });

  it('says the policy cannot be read for now when the home cannot be read', async () => {
    const unreading = TestBed.inject(ApiHome).load();
    server.expectOne('/api').flush(null, { status: 502, statusText: 'Bad Gateway' });
    await unreading;
    const fixture = TestBed.createComponent(Policies);
    fixture.detectChanges();
    await settled(fixture);

    expect(document.querySelector('[role="alert"]')?.textContent).toContain(
      'The policy is unavailable for now. Try again in a moment.',
    );
  });
});
