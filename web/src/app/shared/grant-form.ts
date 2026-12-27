import { DecimalPipe, NgTemplateOutlet } from '@angular/common';
import {
  afterNextRender,
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  ElementRef,
  inject,
  Injector,
  input,
  LOCALE_ID,
  output,
  signal,
  untracked,
  viewChild,
} from '@angular/core';
import { form, FormField, FormRoot, required, validate } from '@angular/forms/signals';
import { components } from '@contract';
import { Refusal } from '@shared/refusal';
import { Sending } from '@shared/sending';
import { WHY_MANDATORY } from '@shared/why-mandatory';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';

type ConsiderWaiver = components['schemas']['ConsiderWaiver'];
type ConsequenceView = components['schemas']['ConsequenceView'];
type CoveredRecordView = components['schemas']['CoveredRecordView'];
type GrantWaiver = components['schemas']['GrantWaiver'];
type Problem = components['schemas']['Problem'];

/** How far a waiver reaches: the one finding by default, or every finding in the artefact. */
type Breadth = 'finding' | 'artefact';

/** What granting would do, computed by the server before anything is granted. */
export interface Consequence {
  readonly waiver: ConsiderWaiver;
  readonly covers: CoveredRecordView[];
  readonly moreCovered: ConsequenceView['moreCovered'];
  readonly leavesOut: ConsequenceView['leavesOut'];
  readonly suppressedFindings: ConsequenceView['suppressedFindings'];
}

const DAYS_BEFORE_EXPIRY = 30;

const EXPIRY_REFUSED = [
  'urn:vauban:problem:waiver-beyond-cap',
  'urn:vauban:problem:waiver-already-expired',
];

/** Asks for a waiver: justified, expiring, and shown what it would suppress before it is granted. */
@Component({
  selector: 'vb-grant-form',
  imports: [
    DecimalPipe,
    FormRoot,
    FormField,
    HlmButtonImports,
    HlmFieldImports,
    HlmInputImports,
    NgTemplateOutlet,
    Refusal,
    Sending,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <form [formRoot]="grantForm" class="flex flex-col gap-4">
      @if (!prefill()) {
        <hlm-field>
          <label hlmFieldLabel for="waiver-repository" i18n>Repository (required)</label>
          <select hlmInput id="waiver-repository" [formField]="grantForm.repository">
            @for (repository of grantable(); track repository) {
              <option [value]="repository">{{ repository }}</option>
            }
          </select>
        </hlm-field>
        <hlm-field>
          <label hlmFieldLabel for="waiver-advisory" i18n>Advisory (required)</label>
          <input hlmInput type="text" id="waiver-advisory" [formField]="grantForm.advisory" />
          @if (grantForm.advisory().touched()) {
            @for (error of grantForm.advisory().errors(); track error) {
              <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
            }
          }
        </hlm-field>
        <hlm-field>
          <label hlmFieldLabel for="waiver-artefact" i18n>Artefact digest (required)</label>
          <input hlmInput type="text" id="waiver-artefact" [formField]="grantForm.artefact" />
          @if (grantForm.artefact().touched()) {
            @for (error of grantForm.artefact().errors(); track error) {
              <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
            }
          }
        </hlm-field>
        <fieldset class="flex flex-col gap-2">
          <legend class="mb-2 text-sm font-medium" i18n>What it waives</legend>
          <div class="flex items-center gap-2 text-sm">
            <input
              type="radio"
              id="waiver-breadth-finding"
              name="waiver-breadth"
              [checked]="breadth() === 'finding'"
              (change)="widen('finding')"
            />
            <label for="waiver-breadth-finding" i18n>This finding only</label>
          </div>
          <div class="flex items-center gap-2 text-sm">
            <input
              type="radio"
              id="waiver-breadth-artefact"
              name="waiver-breadth"
              [checked]="breadth() === 'artefact'"
              (change)="widen('artefact')"
            />
            <label for="waiver-breadth-artefact" i18n
              >Every finding of this advisory in the artefact</label
            >
          </div>
        </fieldset>
        @if (breadth() === 'finding') {
          <hlm-field>
            <label hlmFieldLabel for="waiver-component" i18n>Component purl (required)</label>
            <input hlmInput type="text" id="waiver-component" [formField]="grantForm.component" />
            @if (grantForm.component().touched()) {
              @for (error of grantForm.component().errors(); track error) {
                <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
              }
            }
          </hlm-field>
        }
      }
      <hlm-field>
        <label hlmFieldLabel for="waiver-justification" i18n>Justification (required)</label>
        <textarea
          hlmInput
          id="waiver-justification"
          rows="3"
          [formField]="grantForm.justification"
          [aria-describedby]="'waiver-justification-hint'"
        ></textarea>
        <p id="waiver-justification-hint" class="text-muted-foreground text-sm">
          {{ whyMandatory }}
        </p>
        @if (grantForm.justification().touched()) {
          @for (error of grantForm.justification().errors(); track error) {
            <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
          }
        }
      </hlm-field>
      <hlm-field>
        <label hlmFieldLabel for="waiver-expiry" i18n>Expires on (required)</label>
        <input
          hlmInput
          type="date"
          id="waiver-expiry"
          [formField]="grantForm.expiresOn"
          [aria-describedby]="'waiver-expiry-hint'"
        />
        <p id="waiver-expiry-hint" class="text-muted-foreground text-sm">
          <ng-container i18n="@@waiver.endsOn"
            >It ends at 00:00 UTC on that day, {{ latestExpiry() }} at the latest.</ng-container
          >&ngsp;<ng-container i18n="@@waiver.refusalReturns"
            >If the finding is still there, the refusal returns.</ng-container
          >
        </p>
        @if (grantForm.expiresOn().touched()) {
          @for (error of grantForm.expiresOn().errors(); track error) {
            <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
          }
        }
      </hlm-field>
      <div
        [class]="
          consequence() ? 'ruled flex flex-col gap-2 border-b pb-4 *:first:mt-3' : 'contents'
        "
      >
        <div role="status" class="flex flex-col gap-2" [class.sr-only]="!consequence()">
          @if (consequence(); as shown) {
            @if (typeof shown.suppressedFindings === 'number') {
              <!-- prettier-ignore -->
              <p class="font-medium" i18n="@@waiver.suppresses">{shown.suppressedFindings, plural, =0 {It would suppress no finding.} =1 {It would suppress 1 finding.} other {It would suppress {{ shown.suppressedFindings }} findings.}}</p>
            }
            <p class="text-sm break-all">{{ reach(shown.waiver) }}</p>
            @for (covered of shown.covers; track covered.record) {
              <p class="text-sm break-all">{{ covering(covered) }}</p>
            }
            @if (shown.moreCovered > 0) {
              <!-- prettier-ignore -->
              <p class="text-sm" i18n="@@waiver.moreCovered">{shown.moreCovered, plural, =1 {Covers 1 more advisory, not found in what it waives.} other {Covers {{ shown.moreCovered | number }} more advisories, none found in what it waives.}}</p>
            }
            <p class="text-sm break-words" i18n="@@waiver.coversUpstream">
              It also covers any other advisory that comes from
              <code class="font-mono">{{ shown.waiver.advisory }}</code> alone, even one published
              after it is granted, until it expires.
            </p>
            @if (shown.leavesOut?.length === 1) {
              <p class="text-sm break-words" i18n="@@waiver.leavesOutOne">
                It doesn’t cover <code class="font-mono">{{ shown.leavesOut![0] }}</code>, which
                also concerns other CVEs: waive that one by its own id.
              </p>
            } @else if (shown.leavesOut && shown.leavesOut.length > 1) {
              <p class="text-sm break-words" i18n="@@waiver.leavesOutSeveral">
                It doesn’t cover <ng-container [ngTemplateOutlet]="leftOut" />, which also concern
                other CVEs: waive each by its own id.
              </p>
              <!-- prettier-ignore -->
              <ng-template #leftOut>@for (part of eitherOf(shown.leavesOut); track $index) {@if (part.type === 'element') {<code class="font-mono">{{ part.value }}</code>} @else {{{ part.value }}}}</ng-template>
            }
            <p i18n>It expires on {{ grantForm.expiresOn().value() }} at 00:00 UTC.</p>
            <p class="text-muted-foreground text-sm" i18n>
              Revoking it ends it at once; either way it stays registered for audit.
            </p>
          }
        </div>
        @if (consequence(); as shown) {
          <div class="flex gap-2">
            <button
              #grantButton
              hlmBtn
              type="button"
              [vbSending]="isGranting()"
              (keydown)="ignoreHeld($event)"
              (click)="granted(shown)"
            >
              @if (isGranting()) {
                <ng-container i18n>Granting…</ng-container>
              } @else {
                <ng-container i18n>Grant waiver</ng-container>
              }
            </button>
            <button hlmBtn variant="outline" type="button" (click)="changed()" i18n>
              Change it
            </button>
          </div>
        } @else {
          <div>
            <button #reviewButton hlmBtn type="submit" [vbSending]="isReviewing()">
              @if (isReviewing()) {
                <ng-container i18n>Reviewing…</ng-container>
              } @else {
                <ng-container i18n>Review</ng-container>
              }
            </button>
          </div>
        }
      </div>
      @if (refusal(); as refusal) {
        @if (!isExpiryRefused(refusal)) {
          <vb-refusal [problem]="refusal" />
        }
      }
    </form>
  `,
})
export class GrantForm {
  private readonly locale = inject(LOCALE_ID);
  private readonly injector = inject(Injector);
  private readonly grantButton = viewChild<ElementRef<HTMLButtonElement>>('grantButton');
  private readonly reviewButton = viewChild<ElementRef<HTMLButtonElement>>('reviewButton');

  /** The repositories the caller may waive in, asked when no prefill fixes one. */
  public readonly grantable = input<string[]>([]);
  /** The waiver a denial offers: what it fixes is not asked again. */
  public readonly prefill = input<ConsiderWaiver | undefined>();
  /** The latest day the server lets a waiver last to. */
  public readonly latestExpiry = input.required<string>();
  public readonly consequence = input<Consequence | undefined>();
  public readonly refusal = input<Problem | undefined>();
  public readonly isReviewing = input(false);
  public readonly isGranting = input(false);

  public readonly consider = output<ConsiderWaiver>();
  public readonly grant = output<GrantWaiver>();
  /** The considered waiver no longer stands: the person changes it. */
  public readonly change = output<void>();

  protected readonly whyMandatory = WHY_MANDATORY;
  protected readonly breadth = signal<Breadth>('finding');

  /** The expiry the server refused to grant, and why, until another refusal. */
  private readonly refusedExpiry = computed(() => {
    const refusal = this.refusal();
    return refusal && this.isExpiryRefused(refusal)
      ? { day: untracked(() => this.grantForm.expiresOn().value()), why: refusal.detail }
      : undefined;
  });

  public readonly grantForm = form(
    signal({
      repository: '',
      advisory: '',
      artefact: '',
      component: '',
      justification: '',
      expiresOn: daysFromToday(DAYS_BEFORE_EXPIRY),
    }),
    (schemaPath) => {
      required(schemaPath.advisory, {
        message: $localize`An advisory is required.`,
        when: () => !this.prefill(),
      });
      required(schemaPath.artefact, {
        message: $localize`An artefact digest is required.`,
        when: () => !this.prefill(),
      });
      required(schemaPath.component, {
        message: $localize`A component purl is required to waive one finding.`,
        when: () => !this.prefill() && this.breadth() === 'finding',
      });
      required(schemaPath.justification, { message: $localize`A justification is required.` });
      required(schemaPath.expiresOn, { message: $localize`An expiry is required.` });
      validate(schemaPath.expiresOn, ({ value }) => this.whyRefused(value()));
    },
    {
      submission: {
        action: async () => {
          if (!this.isReviewing()) {
            this.consider.emit(this.considered());
          }
        },
        onInvalid: (field) => field().errorSummary()[0].fieldTree().focusBoundControl(),
      },
    },
  );

  constructor() {
    effect(() => this.grantButton()?.nativeElement.focus());
    effect(() => {
      if (this.refusedExpiry()) {
        const expiry = untracked(this.grantForm.expiresOn);
        expiry.markAsTouched();
        expiry.focusBoundControl();
      }
    });
  }

  protected isExpiryRefused(refusal: Problem): boolean {
    return EXPIRY_REFUSED.includes(refusal.type);
  }

  private whyRefused(day: string) {
    if (day > this.latestExpiry()) {
      return {
        kind: 'beyond-latest',
        message: $localize`:@@waiver.chooseEarlier:Choose ${this.latestExpiry()}:day: or earlier.`,
      };
    }
    const refused = this.refusedExpiry();
    return refused?.day === day ? { kind: 'refused', message: refused.why } : undefined;
  }

  /** A key still held from Review would grant what nobody has read yet. */
  protected ignoreHeld(key: KeyboardEvent) {
    if (key.repeat) {
      key.preventDefault();
    }
  }

  protected changed() {
    this.change.emit();
    afterNextRender(() => this.reviewButton()?.nativeElement.focus(), { injector: this.injector });
  }

  protected widen(breadth: Breadth) {
    this.breadth.set(breadth);
    this.change.emit();
  }

  /** What the waiver would reach: its advisory, for which components, in which repository. */
  protected reach({ advisory, repository, scope }: ConsiderWaiver): string {
    switch (scope.kind) {
      case 'finding':
        return $localize`It would waive ${advisory}:advisory: for ${scope.component}:component: in artefact ${shortDigest(scope.artefact)}:artefact:, in ${repository}:repository:.`;
      case 'artefact':
        return $localize`It would waive ${advisory}:advisory: for every component of artefact ${shortDigest(scope.artefact)}:artefact:, in ${repository}:repository:.`;
      case 'component':
        return $localize`It would waive ${advisory}:advisory: for ${scope.component}:component: in every artefact of ${repository}:repository:.`;
      case 'repository':
        return scope.repository === repository
          ? $localize`It would waive ${advisory}:advisory: for everything ${repository}:repository: holds.`
          : $localize`It would waive ${advisory}:advisory: for everything ${scope.repository}:waived: holds, under ${repository}:repository:’s policy.`;
    }
  }

  protected covering(covered: CoveredRecordView): string {
    if (covered.alsoKnownAs.length === 0) {
      return $localize`Covers ${covered.record}:record:.`;
    }
    const aliases = new Intl.ListFormat(this.locale, { type: 'conjunction' }).format(
      covered.alsoKnownAs,
    );
    return $localize`Covers ${covered.record}:record:, also known as ${aliases}:aliases:.`;
  }

  protected eitherOf(advisories: string[]) {
    return new Intl.ListFormat(this.locale, { type: 'disjunction' }).formatToParts(advisories);
  }

  protected granted(consequence: Consequence) {
    if (this.isGranting()) {
      return;
    }
    const { justification, expiresOn } = this.grantForm().value();
    this.grant.emit({
      ...consequence.waiver,
      justification,
      expiresAt: `${expiresOn}T00:00:00Z`,
    });
  }

  private considered(): ConsiderWaiver {
    const fixed = this.prefill();
    if (fixed) {
      return fixed;
    }
    const { repository, advisory, artefact, component } = this.grantForm().value();
    return {
      advisory,
      repository: repository || this.grantable()[0],
      scope:
        this.breadth() === 'finding'
          ? { kind: 'finding', artefact, component }
          : { kind: 'artefact', artefact },
    };
  }
}

function shortDigest(digest: string): string {
  return digest.slice(0, 'sha256:'.length + 12);
}

function daysFromToday(days: number): string {
  const day = new Date();
  day.setUTCDate(day.getUTCDate() + days);
  return day.toISOString().slice(0, 10);
}
