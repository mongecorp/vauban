import {
  ChangeDetectionStrategy,
  Component,
  inject,
  input,
  LOCALE_ID,
  signal,
} from '@angular/core';
import { form, FormField, FormRoot, required } from '@angular/forms/signals';
import { components } from '@contract';
import { Refusal } from '@shared/refusal';
import { WHY_IT_EXPIRES, WHY_MANDATORY } from '@shared/why-mandatory';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { WaiverRegister } from '../waiver-register.service';

type Affordance = components['schemas']['Affordance'];
type ConsiderWaiver = components['schemas']['ConsiderWaiver'];
type ConsequenceView = components['schemas']['ConsequenceView'];
type CoveredRecordView = components['schemas']['CoveredRecordView'];
type Problem = components['schemas']['Problem'];

/** How far a waiver reaches: the one finding by default, or every finding in the artefact. */
type Breadth = 'finding' | 'artefact';

/** What granting would do, computed by the server before anything is granted. */
interface Consequence {
  readonly waiver: ConsiderWaiver;
  readonly covers: CoveredRecordView[];
  readonly suppressedFindings: ConsequenceView['suppressedFindings'];
}

const DAYS_BEFORE_EXPIRY = 30;

/** Grants a waiver: justified, expiring, and shown what it would suppress before it is granted. */
@Component({
  selector: 'vb-grant-form',
  imports: [FormRoot, FormField, HlmButtonImports, HlmFieldImports, HlmInputImports, Refusal],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <form [formRoot]="grantForm" class="flex flex-col gap-4">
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
        <legend class="text-sm font-medium" i18n>What it waives</legend>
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
        <p id="waiver-expiry-hint" class="text-muted-foreground text-sm">{{ whyItExpires }}</p>
        @if (grantForm.expiresOn().touched()) {
          @for (error of grantForm.expiresOn().errors(); track error) {
            <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
          }
        }
      </hlm-field>
      @if (consequence(); as shown) {
        <div class="flex flex-col gap-2 rounded-md border p-4" aria-live="polite">
          @if (typeof shown.suppressedFindings === 'number') {
            <p class="font-medium">{{ suppresses(shown.suppressedFindings) }}</p>
          }
          @for (covered of shown.covers; track covered.record) {
            <p class="text-sm break-all">{{ covering(covered) }}</p>
          }
          <p i18n>It expires on {{ grantForm.expiresOn().value() }} at 00:00 UTC.</p>
          <p class="text-muted-foreground text-sm" i18n>
            Revoking it ends it at once; either way it stays registered for audit.
          </p>
          <div class="flex gap-2">
            <button hlmBtn type="button" [disabled]="isGranting()" (click)="grant(shown)">
              @if (isGranting()) {
                <ng-container i18n>Granting…</ng-container>
              } @else {
                <ng-container i18n>Grant waiver</ng-container>
              }
            </button>
            <button hlmBtn variant="outline" type="button" (click)="change()" i18n>
              Change it
            </button>
          </div>
        </div>
      } @else {
        <div>
          <button hlmBtn type="submit" [disabled]="grantForm().submitting()">
            @if (grantForm().submitting()) {
              <ng-container i18n>Reviewing…</ng-container>
            } @else {
              <ng-container i18n>Review</ng-container>
            }
          </button>
        </div>
      }
      @if (refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
    </form>
  `,
})
export class GrantForm {
  private readonly register = inject(WaiverRegister);
  private readonly locale = inject(LOCALE_ID);

  public readonly grantOffered = input.required<Affordance>();
  public readonly consequenceOffered = input.required<Affordance>();
  public readonly grantable = input.required<string[]>();

  protected readonly whyMandatory = WHY_MANDATORY;
  protected readonly whyItExpires = WHY_IT_EXPIRES;
  protected readonly breadth = signal<Breadth>('finding');
  protected readonly consequence = signal<Consequence | undefined>(undefined);
  protected readonly isGranting = signal(false);
  protected readonly refusal = signal<Problem | undefined>(undefined);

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
      required(schemaPath.advisory, { message: $localize`An advisory is required.` });
      required(schemaPath.artefact, { message: $localize`An artefact digest is required.` });
      required(schemaPath.component, {
        message: $localize`A component purl is required to waive one finding.`,
        when: () => this.breadth() === 'finding',
      });
      required(schemaPath.justification, { message: $localize`A justification is required.` });
      required(schemaPath.expiresOn, { message: $localize`An expiry is required.` });
    },
    {
      submission: {
        action: async () => {
          this.refusal.set(undefined);
          const waiver = this.considered();
          const sent = await this.register.consider(this.consequenceOffered(), waiver);
          if ('problem' in sent) {
            this.refusal.set(sent.problem);
            return;
          }
          this.consequence.set({
            waiver,
            covers: sent.answer.covers,
            suppressedFindings: sent.answer.suppressedFindings,
          });
        },
      },
    },
  );

  protected widen(breadth: Breadth) {
    this.breadth.set(breadth);
    this.consequence.set(undefined);
  }

  protected change() {
    this.consequence.set(undefined);
  }

  protected suppresses(findings: number): string {
    return `It would suppress ${findings} finding${findings === 1 ? '' : 's'}.`;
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

  protected async grant(consequence: Consequence) {
    this.isGranting.set(true);
    const { justification, expiresOn } = this.grantForm().value();
    const refusal = await this.register.grant(this.grantOffered(), {
      ...consequence.waiver,
      justification,
      expiresAt: `${expiresOn}T00:00:00Z`,
    });
    this.isGranting.set(false);
    this.refusal.set(refusal);
    if (!refusal) {
      this.consequence.set(undefined);
    }
  }

  private considered(): ConsiderWaiver {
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

function daysFromToday(days: number): string {
  const day = new Date();
  day.setUTCDate(day.getUTCDate() + days);
  return day.toISOString().slice(0, 10);
}
