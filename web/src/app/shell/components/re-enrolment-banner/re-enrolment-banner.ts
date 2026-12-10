import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Session } from '@core/session/session';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { lucideKeyRound } from '@ng-icons/lucide';
import { HlmButtonImports } from '@spartan-ng/helm/button';

/** After a recovery-code sign-in, the invitation to enrol a factor again, until one is or the
 * person says not now. */
@Component({
  selector: 'vb-re-enrolment-banner',
  imports: [HlmButtonImports, NgIcon, RouterLink],
  providers: [provideIcons({ lucideKeyRound })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (invitation(); as invitation) {
      <section
        aria-labelledby="re-enrolment-title"
        class="bg-muted m-6 mb-0 flex flex-wrap items-start gap-3 rounded-md border p-4 text-sm"
      >
        <ng-icon name="lucideKeyRound" class="mt-0.5" aria-hidden="true" />
        <div class="flex min-w-60 flex-1 flex-col gap-1">
          <p id="re-enrolment-title" class="font-medium" i18n>You signed in with a recovery code</p>
          <p i18n>
            That code is used up.
            {invitation.recoveryCodesLeft, plural,
              =1 {1 is left.}
              other {{{ invitation.recoveryCodesLeft }} are left.}
            }
            If you no longer have your authenticator app or passkey, add a new one now and remove
            the one you lost.
          </p>
        </div>
        <div class="flex gap-2">
          <a hlmBtn variant="outline" size="sm" routerLink="/supply/settings/second-factors" i18n
            >Your second factors</a
          >
          <button
            hlmBtn
            variant="ghost"
            size="sm"
            type="button"
            (click)="isDismissed.set(true)"
            i18n
          >
            Not now
          </button>
        </div>
      </section>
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
