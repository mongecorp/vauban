import {
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  input,
  signal,
  viewChild,
} from '@angular/core';
import { components } from '@contract';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { signRevoke } from '@shared/signs';
import { HlmTooltip } from '@spartan-ng/helm/tooltip';
import { Confirmation } from '@shared/confirmation';
import { Sign } from '@shared/sign';
import { TableImports } from '@shared/table';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { InFlight, Sending } from '@shared/sending';

type ScopeView = components['schemas']['ScopeView'];
type WaiverView = components['schemas']['WaiverView'];

/** One registered waiver: what it covers, why, until when, and its revocation where offered. */
@Component({
  selector: 'tbody[vbWaiverRow]',
  imports: [Confirmation, HlmButtonImports, HlmTooltip, NgIcon, Sign, TableImports, Sending],
  providers: [provideIcons({ signRevoke })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <tr [class.[&>*]:border-b-0]="isExpanded()">
      <th vbCell scope="row">
        <button
          type="button"
          class="block text-left underline-offset-4 hover:underline"
          [attr.aria-expanded]="isExpanded()"
          (click)="isExpanded.set(!isExpanded())"
        >
          <span class="line-clamp-1 font-semibold break-all">{{ waiver().advisory }}</span>
        </button>
        <span class="text-muted-foreground line-clamp-1 text-xs break-all">{{
          waiver().repository ?? noLongerDeclared
        }}</span>
      </th>
      <td vbCell>
        <span class="line-clamp-2 wrap-anywhere">{{ covers(waiver().scope, true) }}</span>
      </td>
      <td vbCell>
        <span class="line-clamp-2 wrap-anywhere">{{ waiver().justification }}</span>
      </td>
      <td vbCell class="tabular-nums">
        {{ standing() }}
        @if (waiver().standing === 'expiring') {
          <span class="flex items-center gap-1 text-xs"
            ><vb-sign name="signAttention" class="text-xs!" /><ng-container i18n
              >within 7 days</ng-container
            ></span
          >
        }
      </td>
      <td vbCell class="pr-0! text-right">
        @if (waiver().revoke) {
          <button
            #revokeButton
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
            consequence="What it covers is judged again without it, and may then be refused. A revoked waiver is not put back: you would grant another."
            i18n-consequence
            action="Revoke waiver"
            i18n-action
            [isAsking]="isAskingToRevoke()"
            (confirmed)="revoke()"
            (cancelled)="isAskingToRevoke.set(false)"
          />
        }
      </td>
    </tr>
    @if (isExpanded()) {
      <tr>
        <td colspan="5" class="border-b pb-4">
          <p class="wrap-anywhere">{{ covers(waiver().scope) }}</p>
          <p class="mt-1 wrap-anywhere">“{{ waiver().justification }}”</p>
          @if (waiver().coversUpstream && isInForce()) {
            <p class="text-muted-foreground mt-1 break-words" i18n="@@waiver.rowCoversUpstream">
              Also covers any advisory that comes from
              <code class="font-mono">{{ waiver().advisory }}</code> alone, even one published since
              it was granted.
            </p>
          }
        </td>
      </tr>
    }
  `,
})
export class WaiverRow {
  public readonly waiver = input.required<WaiverView>();
  public readonly revoking = input.required<(waiver: WaiverView) => Promise<void>>();

  private readonly revokeButton = viewChild<ElementRef<HTMLElement>>('revokeButton');

  protected readonly isAskingToRevoke = signal(false);
  protected readonly inFlight = new InFlight();
  /** Whether all it covers, and why, is shown in full under it. */
  protected readonly isExpanded = signal(false);
  protected readonly noLongerDeclared = $localize`no longer declared`;

  protected covers(scope: ScopeView, isShort = false): string {
    const named = (digest: string) => (isShort ? shortDigest(digest) : digest);
    switch (scope.kind) {
      case 'finding':
        return $localize`${scope.component}:component: in ${named(scope.artefact)}:artefact:`;
      case 'artefact':
        return $localize`every finding in ${named(scope.artefact)}:artefact:`;
      case 'repository':
        return $localize`every finding in ${scope.repository}:repository:`;
      case 'component':
        return $localize`${scope.component}:component:, wherever it is found`;
    }
  }

  protected isInForce(): boolean {
    return ['in-force', 'expiring'].includes(this.waiver().standing);
  }

  protected standing(): string {
    const { standing, expiresAt, endedAt } = this.waiver();
    if (this.isInForce()) {
      return day(expiresAt);
    }
    if (standing === 'expired') {
      return $localize`expired ${day(expiresAt)}:day:`;
    }
    const ended = day(endedAt ?? expiresAt);
    if (standing === 'revoked') {
      return $localize`revoked ${ended}:day:`;
    }
    return $localize`lapsed ${ended}:day:`;
  }

  protected revokeLabel(): string {
    const { advisory, scope } = this.waiver();
    return $localize`Revoke the waiver of ${advisory}:advisory: for ${this.covers(scope)}:scope:…`;
  }

  protected revokeQuestion(): string {
    const { advisory, scope } = this.waiver();
    return $localize`:@@waiver.revoke-question:Revoke the waiver of ${advisory}:advisory: for ${this.covers(scope)}:scope:?`;
  }

  protected revoke(): Promise<void | undefined> {
    this.isAskingToRevoke.set(false);
    return this.inFlight.once('revoke', () => this.revoking()(this.waiver()));
  }

  /** Moves focus to its Revoke. */
  focus(): void {
    this.revokeButton()?.nativeElement.focus();
  }
}

function day(instant: string): string {
  return instant.slice(0, 10);
}

function shortDigest(digest: string): string {
  return digest.slice(0, 'sha256:'.length + 12);
}
