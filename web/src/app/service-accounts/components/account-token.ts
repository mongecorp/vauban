import { ChangeDetectionStrategy, Component } from '@angular/core';
import { Confirmation } from '@shared/confirmation';
import { Sign } from '@shared/sign';
import { TableImports } from '@shared/table';
import { TokenRow } from '@shared/token-row';
import { HlmButtonImports } from '@spartan-ng/helm/button';

/** A service account's token, as a row under its account: what it reaches, and until when. */
@Component({
  selector: 'tr[vbAccountToken]',
  imports: [Confirmation, HlmButtonImports, Sign, TableImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <th scope="row" class="border-b py-3 pr-4 pl-9 align-top font-normal">
      <span class="font-medium break-all" [class.text-muted-foreground]="token().revokedAt">{{
        token().name
      }}</span>
      @if (token().isDeclared) {
        <span class="text-muted-foreground block text-xs" i18n>from the declared Secret</span>
      }
    </th>
    <td vbCell [class.text-muted-foreground]="token().revokedAt">
      @for (entry of token().scope; track $index) {
        <span class="block">{{ entry.action }} on {{ entry.repository }}</span>
      } @empty {
        {{ unnarrowed() }}
      }
    </td>
    <td vbCell>
      <span #state tabindex="-1">
        @if (token().revokedAt; as revokedAt) {
          <span class="text-muted-foreground" i18n>revoked {{ day(revokedAt) }}</span>
          <span class="text-muted-foreground block text-xs" i18n>kept for audit</span>
        } @else if (hasExpired()) {
          <ng-container i18n>expired {{ day(token().expiresAt) }}</ng-container>
        } @else {
          {{ day(token().expiresAt) }}
          @if (isExpiringSoon()) {
            <span class="item-tag mt-1 flex gap-1" i18n
              ><vb-sign name="signAttention" class="text-xs!" />within 7 days</span
            >
          }
        }
      </span>
    </td>
    <td class="border-b py-2 pr-3 text-right align-top">
      @if (token().affordances.revoke) {
        <button
          hlmBtn
          variant="outline"
          size="sm"
          type="button"
          [attr.aria-label]="revokeLabel()"
          (click)="isAskingToRevoke.set(true)"
          i18n
        >
          Revoke…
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
export class AccountToken extends TokenRow {}
