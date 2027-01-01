import {
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  input,
  signal,
  viewChild,
} from '@angular/core';
import { components } from '@contract';
import { Confirmation } from '@shared/confirmation';
import { Sign } from '@shared/sign';
import { TableImports } from '@shared/table';
import { HlmButtonImports } from '@spartan-ng/helm/button';

type ScopeView = components['schemas']['ScopeView'];
type WaiverView = components['schemas']['WaiverView'];

/** One registered waiver: what it covers, why, until when, and its revocation where offered. */
@Component({
  selector: 'tr[vbWaiverRow]',
  imports: [Confirmation, HlmButtonImports, Sign, TableImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <th scope="row" class="border-b py-3 pr-4 align-top font-normal">
      <span class="font-semibold">{{ waiver().advisory }}</span>
      @if (waiver().standing === 'expiring') {
        <span class="item-tag mt-1 flex gap-1" i18n
          ><vb-sign name="signAttention" class="text-xs!" />Expires within 7 days</span
        >
      }
    </th>
    <td vbCell>
      <span class="wrap-anywhere" [title]="covers(waiver().scope)">{{
        covers(waiver().scope, true)
      }}</span>
      <span class="text-muted-foreground mt-0.5 block">“{{ waiver().justification }}”</span>
      @if (waiver().coversUpstream && isInForce()) {
        <span
          class="text-muted-foreground mt-0.5 block text-xs break-words"
          i18n="@@waiver.rowCoversUpstream"
          >Also covers any advisory that comes from
          <code class="font-mono">{{ waiver().advisory }}</code> alone, even one published since it
          was granted.</span
        >
      }
    </td>
    <td vbCell class="break-words">
      @if (waiver().repository; as repository) {
        {{ repository }}
      } @else {
        <span class="text-muted-foreground" i18n>no longer declared</span>
      }
    </td>
    <td vbCell class="tabular-nums">{{ standing() }}</td>
    <td class="border-b py-2 text-right align-top">
      @if (waiver().revoke) {
        <button
          #revokeButton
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
  `,
})
export class WaiverRow {
  public readonly waiver = input.required<WaiverView>();
  public readonly revoking = input.required<(waiver: WaiverView) => Promise<void>>();

  private readonly revokeButton = viewChild<ElementRef<HTMLElement>>('revokeButton');

  protected readonly isAskingToRevoke = signal(false);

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

  protected revoke(): Promise<void> {
    this.isAskingToRevoke.set(false);
    return this.revoking()(this.waiver());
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
