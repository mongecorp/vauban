import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Session } from '@core/session/session';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { lucideKeyRound } from '@ng-icons/lucide';
import { Banner } from '@shared/banner';
import { HlmButtonImports } from '@spartan-ng/helm/button';

/** After a recovery-code sign-in, the invitation to enrol a factor again, until one is or the
 * person says not now. */
@Component({
  selector: 'vb-re-enrolment-banner',
  imports: [Banner, HlmButtonImports, NgIcon, RouterLink],
  providers: [provideIcons({ lucideKeyRound })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (invitation(); as invitation) {
      <vb-banner
        title="You signed in with a recovery code"
        i18n-title
        (putOff)="isDismissed.set(true)"
      >
        <ng-icon bannerSign name="lucideKeyRound" class="mt-0.5" aria-hidden="true" />
        <p i18n>
          That code is used up.
          {invitation.recoveryCodesLeft, plural,
            =1 {1 is left.}
            other {{{ invitation.recoveryCodesLeft }} are left.}
          }
          If you no longer have your authenticator app or passkey, add a new one now and remove the
          one you lost.
        </p>
        <a
          bannerAction
          hlmBtn
          variant="outline"
          size="sm"
          routerLink="/supply/settings/second-factors"
          i18n
          >Your second factors</a
        >
      </vb-banner>
    }
  `,
})
export class ReEnrolmentBanner {
  private readonly session = inject(Session);

  protected readonly isDismissed = signal(false);

  protected readonly invitation = computed(() => {
    const state = this.session.state();
    if (this.isDismissed() || state.status !== 'authenticated') {
      return undefined;
    }
    return state.view.reEnrolment ?? undefined;
  });
}
