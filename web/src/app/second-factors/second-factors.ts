import {
  afterRenderEffect,
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  inject,
  OnInit,
  signal,
  viewChild,
} from '@angular/core';
import { components } from '@contract';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { signCheck } from '@shared/signs';
import { FreshProof } from '@core/fresh-proof/fresh-proof';
import { Toasts } from '@core/toasts/toasts';
import { Confirmation } from '@shared/confirmation';
import { FreshProofDialog } from '@shared/fresh-proof-dialog';
import { RecoveryCodes } from '@shared/recovery-codes';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { FactorRow } from './components/factor-row';
import { PasskeyEnrolment } from './components/passkey-enrolment';
import { TotpEnrolment } from './components/totp-enrolment';
import { OwnFactors } from './own-factors.service';
import { Page } from '@shared/page';
import { InFlight, Sending } from '@shared/sending';

type Affordance = components['schemas']['Affordance'];

/** Your second factors: what finishes the sign-in, and the recovery codes. */
@Component({
  selector: 'vb-second-factors',
  imports: [
    Page,
    Confirmation,
    FactorRow,
    FreshProofDialog,
    HlmButtonImports,
    NgIcon,
    PasskeyEnrolment,
    RecoveryCodes,
    TotpEnrolment,
    Sending,
  ],
  providers: [FreshProof, OwnFactors, provideIcons({ signCheck })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section vbPage reading class="gap-8">
      <header class="flex flex-col gap-1">
        <h1 class="page-title" i18n>Your second factors</h1>
        @if (own.refusal(); as refusal) {
          <p class="text-muted-foreground">{{ refusal.detail }}</p>
        } @else {
          <p class="text-muted-foreground text-sm" i18n>
            What finishes your sign-in after the password, and the recovery codes for when you lose
            it.
          </p>
        }
      </header>
      @if (own.factors(); as factors) {
        <section aria-labelledby="authenticator-apps" class="flex flex-col gap-3">
          <div class="flex flex-wrap items-end justify-between gap-3">
            <h2 #apps id="authenticator-apps" tabindex="-1" class="section-title" i18n>
              Authenticator apps
            </h2>
            <vb-totp-enrolment [offered]="factors.enrolTotp" />
          </div>
          <ul class="ruled item-list divide-y border-b">
            @for (factor of factors.totp; track factor.id) {
              <li>
                <vb-factor-row
                  [factor]="factor"
                  kind="Authenticator app"
                  i18n-kind
                  [leavesFocusTo]="apps"
                />
              </li>
            } @empty {
              <li class="text-muted-foreground text-sm" i18n>No authenticator app enrolled.</li>
            }
          </ul>
        </section>
        <section aria-labelledby="passkeys" class="flex flex-col gap-3">
          <div class="flex flex-wrap items-end justify-between gap-3">
            <h2 #passkeys id="passkeys" tabindex="-1" class="section-title" i18n>Passkeys</h2>
            <vb-passkey-enrolment [offered]="factors.enrolPasskey" />
          </div>
          <ul class="ruled item-list divide-y border-b">
            @for (factor of factors.passkeys; track factor.id) {
              <li>
                <vb-factor-row
                  [factor]="factor"
                  kind="Passkey"
                  i18n-kind
                  [leavesFocusTo]="passkeys"
                />
              </li>
            } @empty {
              <li class="text-muted-foreground text-sm" i18n>No passkey enrolled.</li>
            }
          </ul>
        </section>
        <section aria-labelledby="recovery-codes" class="flex flex-col gap-3">
          <h2 id="recovery-codes" class="section-title" i18n>Recovery codes</h2>
          @if (own.shownCodes(); as shown) {
            <div class="flex flex-col gap-3 shown-once p-4">
              <p #codesStatement tabindex="-1" class="flex items-center gap-2 font-medium">
                <ng-icon name="signCheck" aria-hidden="true" />
                @if (shown.isWithFirstFactor) {
                  <ng-container i18n>Your recovery codes — shown once, here, now</ng-container>
                } @else {
                  <ng-container i18n>
                    New recovery codes issued — shown once, here, now
                  </ng-container>
                }
              </p>
              <vb-recovery-codes [codes]="shown.codes" />
              @if (shown.isWithFirstFactor) {
                <p class="text-muted-foreground text-sm" i18n>
                  Each signs you in once if you lose your second factor. Any you had before no
                  longer work. Leaving this page loses these.
                </p>
              } @else {
                <p class="text-muted-foreground text-sm" i18n>
                  Your previous ten no longer work. Leaving this page loses these.
                </p>
              }
            </div>
          }
          <div class="flex flex-wrap items-center justify-between gap-3 ruled border-b pt-4! pb-3">
            <div class="flex flex-1 basis-60 flex-col gap-1">
              <p class="font-medium" i18n>{{ factors.recoveryCodesLeft }} of 10 left</p>
              <p class="text-muted-foreground text-sm" i18n>
                Issuing new codes replaces all ten: the ones you hold stop working at once.
              </p>
            </div>
            <button
              hlmBtn
              variant="outline"
              size="sm"
              type="button"
              [vbSending]="inFlight.has('issue')"
              (click)="isAskingToIssue.set(true)"
              i18n
            >
              Issue new recovery codes…
            </button>
          </div>
          <vb-confirmation
            question="Replace your recovery codes?"
            i18n-question
            consequence="The codes you hold now stop working at once."
            i18n-consequence
            action="Issue new codes"
            i18n-action
            [isAsking]="isAskingToIssue()"
            (confirmed)="issue(factors.issueRecoveryCodes)"
            (cancelled)="isAskingToIssue.set(false)"
          />
        </section>
      }
      <vb-fresh-proof-dialog
        [asked]="own.proof.asked()"
        [refusal]="own.proof.refusal()"
        [proving]="own.proof.proving()"
        (code)="own.proof.proveWithCode($event)"
        (password)="own.proof.proveWithPassword($event)"
        (passkey)="own.proof.proveWithPasskey()"
        (cancelled)="own.proof.cancel()"
      />
    </section>
  `,
})
export class SecondFactors implements OnInit {
  private readonly codesStatement = viewChild<ElementRef<HTMLElement>>('codesStatement');

  protected readonly own = inject(OwnFactors);

  private readonly toasts = inject(Toasts);
  protected readonly isAskingToIssue = signal(false);
  protected readonly inFlight = new InFlight();

  constructor() {
    afterRenderEffect(() => {
      if (this.own.shownCodes()) {
        this.codesStatement()?.nativeElement.focus();
      }
    });
  }

  ngOnInit(): Promise<void> {
    return this.own.load();
  }

  protected async issue(offered: Affordance) {
    this.isAskingToIssue.set(false);
    const issued = await this.inFlight.once('issue', () => this.own.issueRecoveryCodes(offered));
    if (issued && 'problem' in issued) {
      this.toasts.refuse(
        $localize`:@@recovery-codes.not-issued:Could not issue new recovery codes.`,
        issued.problem,
      );
    }
  }
}
