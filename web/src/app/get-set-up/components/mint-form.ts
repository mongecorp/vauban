import { ChangeDetectionStrategy, Component, inject, input, signal } from '@angular/core';
import { form, FormField, FormRoot, required } from '@angular/forms/signals';
import { components } from '@contract';
import { Refusal } from '@shared/refusal';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { OwnTokens } from '../own-tokens.service';

type Affordance = components['schemas']['Affordance'];
type Problem = components['schemas']['Problem'];
type ReachableView = components['schemas']['ReachableView'];
type ScopeEntry = components['schemas']['ScopeEntry'];

/** The expiries a token may be minted with; there is no choice that never expires. */
const EXPIRIES = [30, 90, 180, 365] as const;

/** Creates a token: a name, an expiry it must have, and optionally the reach it is narrowed to. */
@Component({
  selector: 'vb-mint-form',
  imports: [FormRoot, FormField, HlmButtonImports, HlmFieldImports, HlmInputImports, Refusal],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <form [formRoot]="mintForm" class="flex flex-col gap-4">
      <hlm-field>
        <label hlmFieldLabel for="token-name" i18n>Name (required)</label>
        <input
          hlmInput
          type="text"
          id="token-name"
          [aria-describedby]="'token-name-rule'"
          [formField]="mintForm.name"
        />
        <p hlmFieldDescription id="token-name-rule" i18n>
          Lowercase letters, digits and <code class="font-mono">.</code>&ngsp;<code
            class="font-mono"
            >_</code
          >&ngsp;<code class="font-mono">-</code>, starting with a letter or a digit.
        </p>
        @if (mintForm.name().touched()) {
          @for (error of mintForm.name().errors(); track error) {
            <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
          }
        }
      </hlm-field>
      <hlm-field>
        <label hlmFieldLabel for="token-expiry" i18n>Expires (required)</label>
        <select
          hlmInput
          id="token-expiry"
          [formField]="mintForm.expiresInDays"
          [aria-describedby]="'token-expiry-hint'"
        >
          @for (days of expiries; track days) {
            <option [value]="days" i18n>{{ days }} days</option>
          }
        </select>
        <p id="token-expiry-hint" class="text-muted-foreground text-sm" i18n>
          Tokens without expiry cannot be safely inherited.
        </p>
      </hlm-field>
      @if (reachable().length > 0) {
        <fieldset class="flex flex-col gap-2">
          <legend class="text-sm font-medium" i18n>Narrow it to (optional)</legend>
          @for (entry of choices(); track entry.repository + entry.action) {
            <div class="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                [id]="'scope-' + $index"
                [checked]="isChosen(entry)"
                (change)="toggle(entry)"
              />
              <label [for]="'scope-' + $index" i18n
                >{{ entry.action }} on {{ entry.repository }}</label
              >
            </div>
          }
          <p class="text-muted-foreground text-sm" i18n>
            Nothing ticked, the token reaches everything you may do.
          </p>
        </fieldset>
      }
      <p class="font-medium" i18n>This token is shown once and never again.</p>
      <div>
        <button hlmBtn type="submit" [disabled]="mintForm().submitting()">
          @if (mintForm().submitting()) {
            <ng-container i18n>Creating…</ng-container>
          } @else {
            <ng-container i18n>Create token</ng-container>
          }
        </button>
      </div>
      @if (refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
    </form>
  `,
})
export class MintForm {
  private readonly own = inject(OwnTokens);

  public readonly offered = input.required<Affordance>();
  public readonly reachable = input.required<ReachableView[]>();

  protected readonly expiries = EXPIRIES;
  protected readonly refusal = signal<Problem | undefined>(undefined);
  private readonly chosen = signal<ScopeEntry[]>([]);

  public readonly mintForm = form(
    signal({ name: '', expiresInDays: '90' }),
    (schemaPath) => {
      required(schemaPath.name, { message: $localize`A name is required.` });
    },
    {
      submission: {
        action: async (field) => {
          const { name, expiresInDays } = field().value();
          const scope = this.chosen();
          const refusal = await this.own.mint(this.offered(), {
            name,
            expiresInDays: Number(expiresInDays),
            ...(scope.length > 0 ? { scope } : {}),
          });
          this.refusal.set(refusal);
        },
      },
    },
  );

  protected choices(): ScopeEntry[] {
    return this.reachable().flatMap((reachable) =>
      reachable.actions.map((action) => ({ repository: reachable.repository, action })),
    );
  }

  protected isChosen(entry: ScopeEntry): boolean {
    return this.chosen().some((chosen) => isSame(chosen, entry));
  }

  protected toggle(entry: ScopeEntry) {
    this.chosen.update((chosen) =>
      this.isChosen(entry) ? chosen.filter((kept) => !isSame(kept, entry)) : [...chosen, entry],
    );
    void this.own.previewReach(this.chosen());
  }
}

function isSame(left: ScopeEntry, right: ScopeEntry): boolean {
  return left.repository === right.repository && left.action === right.action;
}
