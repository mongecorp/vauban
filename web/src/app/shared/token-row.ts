import {
  afterRenderEffect,
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  input,
  signal,
  viewChild,
} from '@angular/core';
import { components } from '@contract';
import { Confirmation } from '@shared/confirmation';
import { Refusal } from '@shared/refusal';
import { Sign } from '@shared/sign';
import { HlmButtonImports } from '@spartan-ng/helm/button';

type Problem = components['schemas']['Problem'];
type TokenView = components['schemas']['TokenView'];

/** How soon before its expiry a live token is marked as about to expire. */
const EXPIRY_NOTICE_MS = 7 * 24 * 60 * 60 * 1000;

/** A token: live with its revocation, or revoked and kept for audit. */
@Component({
  selector: 'vb-token-row',
  imports: [Confirmation, HlmButtonImports, Refusal, Sign],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="flex flex-col gap-2 py-3">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="flex flex-1 basis-60 flex-col">
          <span [class.text-muted-foreground]="token().revokedAt">{{ token().name }}</span>
          <span #state tabindex="-1" class="text-muted-foreground text-sm" i18n>
            @if (token().revokedAt; as revokedAt) {
              revoked {{ day(revokedAt) }} · kept for audit
            } @else if (hasExpired()) {
              expired {{ day(token().expiresAt) }}
            } @else if (isExpiringSoon()) {
              <vb-sign name="signAttention" class="align-text-bottom" /> expires
              {{ day(token().expiresAt) }}, within 7 days
            } @else {
              expires {{ day(token().expiresAt) }}
            }
            · {{ reach() }}
            @if (token().isDeclared) {
              · from the Secret the access declaration names
            }
          </span>
        </div>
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
      </div>
      @if (refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
    </div>
  `,
})
export class TokenRow {
  public readonly token = input.required<TokenView>();
  /** What it reaches when nothing narrows it, in words. */
  public readonly unnarrowed = input.required<string>();
  /** Revokes it, answering why when that is refused. */
  public readonly revoking = input.required<(token: TokenView) => Promise<Problem | undefined>>();

  protected readonly refusal = signal<Problem | undefined>(undefined);
  protected readonly isAskingToRevoke = signal(false);
  private readonly state = viewChild.required<ElementRef<HTMLElement>>('state');
  /** Whether this row revoked its token and keeps focus until the row says so. */
  private isRevoking = false;

  constructor() {
    afterRenderEffect(() => {
      const isRevoked = Boolean(this.token().revokedAt);
      if (isRevoked && this.isRevoking) {
        this.isRevoking = false;
        this.state().nativeElement.focus();
      }
    });
  }

  protected hasExpired(): boolean {
    return this.timeLeft() <= 0;
  }

  protected isExpiringSoon(): boolean {
    const left = this.timeLeft();
    return left > 0 && left <= EXPIRY_NOTICE_MS;
  }

  private timeLeft(): number {
    return Date.parse(this.token().expiresAt) - Date.now();
  }

  protected revokeLabel(): string {
    return $localize`Revoke ${this.token().name}:name:…`;
  }

  protected revokeQuestion(): string {
    return $localize`Revoke the token ${this.token().name}:name:?`;
  }

  protected revokeConsequence(): string {
    return this.token().isDeclared
      ? $localize`Anything still using it is refused from its next request. The access declaration takes it from a Secret: put a new token in that Secret, or the next upgrade fails.`
      : $localize`Anything still using it is refused from its next request.`;
  }

  protected day(instant: string): string {
    return instant.slice(0, 10);
  }

  protected reach(): string {
    const scope = this.token().scope;
    if (!scope) {
      return this.unnarrowed();
    }
    return scope
      .map((entry) => $localize`${entry.action}:action: on ${entry.repository}:repository:`)
      .join(', ');
  }

  protected async revoke() {
    this.isAskingToRevoke.set(false);
    this.isRevoking = true;
    const refusal = await this.revoking()(this.token());
    if (refusal) {
      this.isRevoking = false;
    }
    this.refusal.set(refusal);
  }
}
