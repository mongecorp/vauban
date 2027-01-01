import { ChangeDetectionStrategy, Component, computed, signal } from '@angular/core';
import { components } from '@contract';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { signRevoke } from '@shared/signs';
import { HlmTooltip } from '@spartan-ng/helm/tooltip';
import { Confirmation } from '@shared/confirmation';
import { Sign } from '@shared/sign';
import { TableImports } from '@shared/table';
import { TokenRow } from '@shared/token-row';
import { HlmButtonImports } from '@spartan-ng/helm/button';

type ScopeEntry = components['schemas']['ScopeEntry'];

/** A service account's token, as a row under its account: what it reaches, and until when. */
@Component({
  selector: 'tr[vbAccountToken]',
  imports: [Confirmation, HlmButtonImports, HlmTooltip, NgIcon, Sign, TableImports],
  providers: [provideIcons({ signRevoke })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <ng-content />
    <th vbItemCell scope="row">
      <span
        class="line-clamp-1 font-medium break-all"
        [class.text-muted-foreground]="token().revokedAt"
        >{{ token().name }}</span
      >
      @if (token().isDeclared) {
        <span class="text-muted-foreground block text-xs" i18n>from the declared Secret</span>
      }
    </th>
    <td vbItemCell [class.text-muted-foreground]="token().revokedAt">
      @for (entry of shownScope(); track $index) {
        <span class="block break-words">{{ scopeSaid(entry) }}</span>
      } @empty {
        {{ unnarrowed() }}
      }
      @if (hiddenScope(); as hidden) {
        <button
          type="button"
          class="underline-offset-4 underline"
          (click)="isWholeScopeShown.set(true)"
          i18n
        >
          and {{ hidden }} more
        </button>
      }
    </td>
    <td vbItemCell>
      <div #state tabindex="-1" [class.text-muted-foreground]="token().revokedAt">
        @if (token().revokedAt; as revokedAt) {
          <ng-container i18n>revoked {{ day(revokedAt) }}</ng-container>
          <span class="block text-xs" i18n>kept for audit</span>
        } @else if (hasExpired()) {
          <ng-container i18n>expired {{ day(token().expiresAt) }}</ng-container>
        } @else {
          <span>{{ day(token().expiresAt) }}</span>
          @if (isExpiringSoon()) {
            <span class="flex items-center gap-1 text-xs"
              ><vb-sign name="signAttention" class="text-xs!" /><ng-container i18n
                >within 7 days</ng-container
              ></span
            >
          }
        }
      </div>
    </td>
    <td vbItemCell class="pr-0! text-right">
      @if (token().affordances.revoke) {
        <button
          hlmBtn
          variant="ghost"
          size="icon"
          type="button"
          hlmTooltip="Revoke…"
          i18n-hlmTooltip
          [attr.aria-label]="revokeLabel()"
          (click)="isAskingToRevoke.set(true)"
        >
          <ng-icon name="signRevoke" aria-hidden="true" />
        </button>
        <vb-confirmation
          [question]="revokeQuestion()"
          [consequence]="revokeConsequence()"
          action="Revoke"
          i18n-action
          [isAsking]="isAskingToRevoke()"
          (confirmed)="revoke()"
          (cancelled)="isAskingToRevoke.set(false)"
        />
      }
    </td>
  `,
})
export class AccountToken extends TokenRow {
  protected readonly isWholeScopeShown = signal(false);

  /** The first of what it reaches, so that the row keeps to two lines until asked for the rest. */
  protected readonly shownScope = computed(() => {
    const scope = this.token().scope ?? [];
    return this.isWholeScopeShown() || scope.length <= 2 ? scope : scope.slice(0, 1);
  });
  protected readonly hiddenScope = computed(
    () => (this.token().scope ?? []).length - this.shownScope().length,
  );

  protected scopeSaid({ action, repository }: ScopeEntry): string {
    return $localize`${action}:action: on ${repository}:repository:`;
  }
}
