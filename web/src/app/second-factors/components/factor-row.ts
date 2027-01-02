import { DatePipe, formatDate } from '@angular/common';
import {
  afterNextRender,
  ChangeDetectionStrategy,
  Component,
  computed,
  ElementRef,
  inject,
  Injector,
  input,
  LOCALE_ID,
  signal,
  viewChild,
} from '@angular/core';
import { form, FormField, FormRoot, required } from '@angular/forms/signals';
import { components } from '@contract';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { signCross, signRename } from '@shared/signs';
import { HlmTooltip } from '@spartan-ng/helm/tooltip';
import { Toasts } from '@core/toasts/toasts';
import { Confirmation } from '@shared/confirmation';
import { FitsTheWindow } from '@shared/dialog-fit';
import { HlmDialogImports } from '@spartan-ng/helm/dialog';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmFieldImports } from '@spartan-ng/helm/field';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { Factor, OwnFactors } from '../own-factors.service';
import { Refusal } from '@shared/refusal';
import { InFlight, Sending } from '@shared/sending';
import {
  removalOutcome,
  removeConsequence,
  removeQuestion,
  removeSaid,
  renamedSaid,
  renameSaid,
} from '../words';

type Problem = components['schemas']['Problem'];

const ENROLLED_AT = 'yyyy-MM-dd HH:mm';

/** One enrolled factor: its name, when it was enrolled, and the rename and remove it offers. */
@Component({
  selector: 'vb-factor-row',
  imports: [
    FitsTheWindow,
    HlmDialogImports,
    HlmTooltip,
    NgIcon,
    Confirmation,
    DatePipe,
    FormRoot,
    FormField,
    HlmButtonImports,
    HlmFieldImports,
    HlmInputImports,
    Refusal,
    Sending,
  ],
  providers: [provideIcons({ signCross, signRename })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="flex items-center justify-between gap-3 text-sm">
      <div class="flex min-w-0 flex-col">
        <span class="font-medium break-words">{{ label() }}</span>
        <span class="text-muted-foreground text-xs" i18n>
          enrolled {{ factor().enrolledAt * 1000 | date: enrolledAt : 'UTC' }} UTC
        </span>
      </div>
      <div class="flex shrink-0">
        <button
          #renameButton
          hlmBtn
          variant="ghost"
          size="icon"
          type="button"
          hlmTooltip="Rename"
          i18n-hlmTooltip
          [attr.aria-label]="said.rename(label())"
          (click)="isRenaming.set(true)"
        >
          <ng-icon name="signRename" aria-hidden="true" />
        </button>
        <button
          hlmBtn
          variant="ghost"
          size="icon"
          type="button"
          hlmTooltip="Remove…"
          i18n-hlmTooltip
          [attr.aria-label]="said.remove(label())"
          [vbSending]="inFlight.has('remove')"
          (click)="isAskingToRemove.set(true)"
        >
          <ng-icon name="signCross" aria-hidden="true" />
        </button>
      </div>
    </div>
    <vb-confirmation
      [question]="said.removeQuestion(label())"
      [consequence]="said.removeConsequence(isLast())"
      action="Remove"
      i18n-action
      [isAsking]="isAskingToRemove()"
      (confirmed)="remove()"
      (cancelled)="isAskingToRemove.set(false)"
    />
    @if (isRenaming()) {
      <hlm-dialog [state]="'open'" (closed)="stopRenaming()">
        <ng-template hlmDialogPortal>
          <hlm-dialog-content [showCloseButton]="false" vbFitsTheWindow>
            <hlm-dialog-header>
              <h2 hlmDialogTitle i18n>Rename {{ label() }}</h2>
            </hlm-dialog-header>
            <form [formRoot]="nameForm" class="flex flex-col gap-3 text-sm">
              <hlm-field>
                <label hlmFieldLabel [for]="'name-' + factor().id" i18n>
                  New name for {{ label() }} (required)
                </label>
                <input
                  hlmInput
                  type="text"
                  [id]="'name-' + factor().id"
                  [formField]="nameForm.name"
                />
                @if (nameForm.name().touched()) {
                  @for (error of nameForm.name().errors(); track error) {
                    <hlm-field-error [validator]="error.kind">{{ error.message }}</hlm-field-error>
                  }
                }
              </hlm-field>
              <div class="flex gap-2">
                <button hlmBtn size="sm" type="submit" [vbSending]="nameForm().submitting()">
                  @if (nameForm().submitting()) {
                    <ng-container i18n="@@second-factor.saving">Saving…</ng-container>
                  } @else {
                    <ng-container i18n>Save</ng-container>
                  }
                </button>
                <button
                  hlmBtn
                  variant="ghost"
                  size="sm"
                  type="button"
                  (click)="stopRenaming()"
                  i18n
                >
                  Cancel
                </button>
              </div>
            </form>
            @if (refusal(); as refusal) {
              <vb-refusal [problem]="refusal" />
            }
          </hlm-dialog-content>
        </ng-template>
      </hlm-dialog>
    }
  `,
})
export class FactorRow {
  private readonly own = inject(OwnFactors);
  private readonly locale = inject(LOCALE_ID);
  private readonly toasts = inject(Toasts);
  private readonly injector = inject(Injector);

  public readonly factor = input.required<Factor>();
  /** The kind of factor, which names it until it has a name of its own. */
  public readonly kind = input.required<string>();
  /** What focus moves to once the factor is removed, and its row with it. */
  public readonly leavesFocusTo = input.required<HTMLElement>();

  private readonly renameButton = viewChild<ElementRef<HTMLElement>>('renameButton');

  protected readonly enrolledAt = ENROLLED_AT;
  protected readonly label = computed(() => this.factor().name ?? this.kind());
  protected readonly isRenaming = signal(false);
  protected readonly isAskingToRemove = signal(false);
  protected readonly inFlight = new InFlight();
  protected readonly isLast = computed(() => {
    const factors = this.own.factors();
    return (factors?.totp.length ?? 0) + (factors?.passkeys.length ?? 0) === 1;
  });
  protected readonly said = {
    rename: renameSaid,
    remove: removeSaid,
    removeQuestion,
    removeConsequence,
  };
  protected readonly refusal = signal<Problem | undefined>(undefined);

  public readonly nameForm = form(
    signal({ name: '' }),
    (schemaPath) => required(schemaPath.name, { message: $localize`A name is required.` }),
    {
      submission: {
        action: async (field) => {
          const label = this.label();
          const { name } = field().value();
          const refusal = await this.own.rename(this.factor(), name);
          this.refusal.set(refusal);
          this.isRenaming.set(refusal !== undefined);
          if (!refusal) {
            this.toasts.done(renamedSaid(label, name), () =>
              this.renameButton()?.nativeElement.focus(),
            );
          }
        },
      },
    },
  );

  /** Leaves the name as it is, and focus where renaming was asked for. */
  protected stopRenaming() {
    this.isRenaming.set(false);
    this.refusal.set(undefined);
    afterNextRender(() => this.renameButton()?.nativeElement.focus(), { injector: this.injector });
  }

  protected async remove() {
    this.isAskingToRemove.set(false);
    const outcome = removalOutcome(this.label());
    const next = this.leavesFocusTo();
    const removed = await this.inFlight.once('remove', () =>
      this.own.remove(this.factor(), this.change()),
    );
    this.toasts.settle(removed, outcome, () => next.focus());
  }

  private change(): string {
    const factor = this.factor();
    if (factor.name) {
      return $localize`To remove ${factor.name}:name:.`;
    }
    const enrolled = formatDate(factor.enrolledAt * 1000, ENROLLED_AT, this.locale, 'UTC');
    const kind = this.kind().toLowerCase();
    return $localize`To remove the ${kind}:kind: enrolled ${enrolled}:enrolled: UTC.`;
  }
}
