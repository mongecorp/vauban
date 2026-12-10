import { ChangeDetectionStrategy, Component, inject, input, signal } from '@angular/core';
import { components } from '@contract';
import { Refusal } from '@shared/refusal';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { OwnTokens } from '../own-tokens.service';

type Problem = components['schemas']['Problem'];
type TokenView = components['schemas']['TokenView'];

/** One of the caller's tokens: live with its revocation, or revoked and kept for audit. */
@Component({
  selector: 'vb-token-row',
  imports: [HlmButtonImports, Refusal],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="flex flex-col gap-2 p-3">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="flex flex-col">
          <span [class.text-muted-foreground]="token().revokedAt">{{ token().name }}</span>
          <span class="text-muted-foreground text-sm" i18n>
            @if (token().revokedAt; as revokedAt) {
              revoked {{ day(revokedAt) }} · kept for audit
            } @else {
              expires {{ day(token().expiresAt) }}
            }
            · {{ reach() }}
          </span>
        </div>
        @if (token().affordances.revoke) {
          <button
            hlmBtn
            variant="outline"
            size="sm"
            type="button"
            [attr.aria-label]="'Revoke ' + token().name"
            (click)="revoke()"
            i18n
          >
            Revoke
          </button>
        }
      </div>
      @if (refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
    </div>
  `,
})
export class TokenRow {
  private readonly own = inject(OwnTokens);

  public readonly token = input.required<TokenView>();

  protected readonly refusal = signal<Problem | undefined>(undefined);

  protected day(instant: string): string {
    return instant.slice(0, 10);
  }

  protected reach(): string {
    const scope = this.token().scope;
    if (!scope) {
      return $localize`everything you may do`;
    }
    return scope
      .map((entry) => $localize`${entry.action}:action: on ${entry.repository}:repository:`)
      .join(', ');
  }

  protected async revoke() {
    this.refusal.set(await this.own.revoke(this.token()));
  }
}
