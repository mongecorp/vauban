import {
  ChangeDetectionStrategy,
  Component,
  computed,
  ElementRef,
  inject,
  input,
  signal,
  viewChild,
} from '@angular/core';
import { components } from '@contract';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { Change } from '@core/fresh-proof/fresh-proof';
import { Toasts } from '@core/toasts/toasts';
import { Confirmation } from '@shared/confirmation';
import { Sign } from '@shared/sign';
import { signRevoke } from '@shared/signs';
import { TableImports } from '@shared/table';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmTooltip } from '@spartan-ng/helm/tooltip';
import { InFlight, Sending } from '@shared/sending';

type ScopeEntry = components['schemas']['ScopeEntry'];
type TokenView = components['schemas']['TokenView'];

/** How soon before its expiry a live token is marked as about to expire. */
const EXPIRY_NOTICE_MS = 7 * 24 * 60 * 60 * 1000;

/** A token as a row: what it reaches, until when, or when it was revoked. */
@Component({
  selector: 'tr[vbTokenRow]',
  imports: [Confirmation, HlmButtonImports, HlmTooltip, NgIcon, Sign, TableImports, Sending],
  providers: [provideIcons({ signRevoke })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <ng-content />
    <th vbCell scope="row">
      <span
        class="line-clamp-1 font-medium break-all"
        [class.text-muted-foreground]="token().revokedAt"
        >{{ token().name }}</span
      >
      @if (token().isDeclared) {
        <span class="text-muted-foreground block text-xs" i18n>from the declared Secret</span>
      }
    </th>
    <td vbCell [class.text-muted-foreground]="token().revokedAt">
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
    <td vbCell>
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
    <td vbCell class="pr-0! text-right">
      @if (token().affordances.revoke) {
        <button
          hlmBtn
          variant="ghost"
          size="icon"
          type="button"
          hlmTooltip="Revoke…"
          i18n-hlmTooltip
          [attr.aria-label]="revokeLabel()"
          [vbSending]="inFlight.has('revoke')"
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
export class TokenRow {
  public readonly token = input.required<TokenView>();
  /** What it reaches when nothing narrows it, in words. */
  public readonly unnarrowed = input.required<string>();
  public readonly revoking =
    input.required<(token: TokenView) => Promise<Change<unknown> | undefined>>();

  private readonly toasts = inject(Toasts);
  protected readonly isAskingToRevoke = signal(false);
  protected readonly inFlight = new InFlight();
  private readonly state = viewChild.required<ElementRef<HTMLElement>>('state');

  protected readonly isWholeScopeShown = signal(false);

  /** The first of what it reaches, so that the row keeps to two lines until asked for the rest. */
  protected readonly shownScope = computed(() => {
    const scope = this.token().scope ?? [];
    return this.isWholeScopeShown() || scope.length <= 2 ? scope : scope.slice(0, 1);
  });
  protected readonly hiddenScope = computed(
    () => (this.token().scope ?? []).length - this.shownScope().length,
  );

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

  protected scopeSaid({ action, repository }: ScopeEntry): string {
    return $localize`${action}:action: on ${repository}:repository:`;
  }

  /** Revokes the token, then moves focus to the row's word that it is, as Revoke… leaves. */
  protected async revoke() {
    this.isAskingToRevoke.set(false);
    const { name } = this.token();
    this.toasts.settle(
      await this.inFlight.once('revoke', () => this.revoking()(this.token())),
      {
        done: $localize`:@@token.revoked:The token ${name}:name: is revoked.`,
        refused: $localize`:@@token.not-revoked:Could not revoke the token ${name}:name:.`,
      },
      () => this.state().nativeElement.focus(),
    );
  }
}
