import {
  afterNextRender,
  ChangeDetectionStrategy,
  Component,
  computed,
  ElementRef,
  inject,
  Injector,
  OnInit,
  signal,
  viewChild,
  viewChildren,
} from '@angular/core';
import { components } from '@contract';
import { FreshProof } from '@core/fresh-proof/fresh-proof';
import { FreshProofDialog } from '@shared/fresh-proof-dialog';
import { KeepsSecret, ShowsASecret } from '@shared/leave-guard';
import { Refusal } from '@shared/refusal';
import { Snippet } from '@shared/snippet';
import { TokenRow } from '@shared/token-row';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { CreateForm } from './components/create-form';
import { IssueForm } from './components/issue-form';
import { InstallServiceAccounts } from './install-service-accounts';
import {
  everythingGrantedTo,
  issuedTokenLeavingQuestion,
  issueTokenSaid,
  tokenSaid,
} from './words';
import { Page } from '@shared/page';

type TokenView = components['schemas']['TokenView'];

/** Service accounts: what automation signs its pulls and pushes with. */
@Component({
  selector: 'vb-service-accounts',
  imports: [
    Page,
    CreateForm,
    FreshProofDialog,
    HlmButtonImports,
    IssueForm,
    KeepsSecret,
    Refusal,
    Snippet,
    TokenRow,
  ],
  providers: [FreshProof, InstallServiceAccounts],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section vbPage reading class="gap-8">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold" i18n>Service accounts</h1>
        <p class="text-muted-foreground text-sm" i18n>
          Principals that hold grants and tokens for automation, and never sign in.
        </p>
      </header>
      @if (!install.isOffered()) {
        <p class="text-muted-foreground" i18n>
          There are no service accounts for you to administer.
        </p>
      }
      @if (install.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (install.accounts(); as accounts) {
        <section aria-labelledby="create" class="flex flex-col gap-3">
          <h2 id="create" class="text-muted-foreground text-xs font-semibold uppercase" i18n>
            Create a service account
          </h2>
          <vb-create-service-account />
        </section>
        <section aria-labelledby="accounts" class="flex flex-col gap-3">
          <h2 id="accounts" class="text-muted-foreground text-xs font-semibold uppercase" i18n>
            Service accounts
          </h2>
          <div class="divide-y">
            @for (account of accounts.serviceAccounts; track account.name) {
              <section [attr.aria-label]="account.name" class="flex flex-col gap-3 py-4 first:pt-0">
                <div class="flex flex-wrap items-start justify-between gap-3">
                  <div class="flex flex-1 basis-60 flex-col gap-1">
                    <h3 class="font-medium break-all">{{ account.name }}</h3>
                    @if (account.isDeclared) {
                      <p class="text-muted-foreground text-sm" i18n>
                        Listed by the access declaration. Taken off the list, it goes out of use.
                      </p>
                    }
                  </div>
                  @if (issuingTo() !== account.name) {
                    <button
                      #issueButton
                      hlmBtn
                      variant="outline"
                      size="sm"
                      type="button"
                      [attr.aria-label]="issueTokenSaid(account.name)"
                      (click)="issuingTo.set(account.name)"
                      i18n
                    >
                      Issue a token
                    </button>
                  }
                </div>
                @if (install.issued(); as issued) {
                  @if (issued.account === account.name) {
                    <div
                      class="flex flex-col gap-2 rounded-lg border p-4"
                      [vbKeepsSecret]="leavingQuestion()"
                    >
                      <p #issuedStatement tabindex="-1" class="font-medium break-all" i18n>
                        {{ account.name }} / {{ issued.minted.token.name }} — shown once, here, now
                      </p>
                      <vb-snippet
                        [text]="issued.minted.secret"
                        [names]="tokenSaid(issued.minted.token.name)"
                      />
                      <p class="text-muted-foreground text-sm" i18n>
                        Expires {{ day(issued.minted.token.expiresAt) }}. Leaving this page loses
                        it, and the page asks before you leave.
                      </p>
                    </div>
                  }
                }
                @if (install.tokens()[account.name]; as held) {
                  @if (issuingTo() === account.name) {
                    <vb-issue-token
                      [account]="account"
                      [reachable]="held.reachable"
                      (issued)="showIssued()"
                      (cancelled)="cancelIssuing(account.name)"
                    />
                  }
                  <ul class="divide-y rounded-lg border">
                    @for (token of held.tokens; track token.id) {
                      <li>
                        <vb-token-row
                          [token]="token"
                          [unnarrowed]="everythingGrantedTo(account.name)"
                          [revoking]="revoke"
                        />
                      </li>
                    } @empty {
                      <li class="text-muted-foreground p-3 text-sm" i18n>No token yet.</li>
                    }
                  </ul>
                }
              </section>
            }
            @for (name of accounts.outOfUse; track name) {
              <section [attr.aria-label]="name" class="flex flex-col gap-1 py-4 first:pt-0">
                <h3 class="font-medium break-all">{{ name }}</h3>
                <p class="text-muted-foreground text-sm" i18n>
                  Out of use: the access declaration no longer lists it, and its tokens are refused.
                  Listed again, it needs new ones.
                </p>
              </section>
            }
          </div>
          @if (accounts.serviceAccounts.length === 0 && accounts.outOfUse.length === 0) {
            <p class="text-muted-foreground rounded-lg border p-3 text-sm" i18n>
              No service account yet. A pipeline that pulls or pushes gets one here, with a token of
              its own.
            </p>
          }
          <p role="status" class="text-sm">
            @if (install.revoked(); as revoked) {
              <ng-container i18n>Revoked {{ revoked }}.</ng-container>
            }
          </p>
        </section>
      }
      <vb-fresh-proof-dialog
        [asked]="install.proof.asked()"
        [refusal]="install.proof.refusal()"
        [proving]="install.proof.proving()"
        (code)="install.proof.proveWithCode($event)"
        (password)="install.proof.proveWithPassword($event)"
        (passkey)="install.proof.proveWithPasskey()"
        (cancelled)="install.proof.cancel()"
      />
    </section>
  `,
})
export class ServiceAccounts implements OnInit, ShowsASecret {
  private readonly injector = inject(Injector);
  private readonly issuedStatement = viewChild<ElementRef<HTMLElement>>('issuedStatement');
  private readonly issueButtons = viewChildren<ElementRef<HTMLButtonElement>>('issueButton');

  protected readonly install = inject(InstallServiceAccounts);

  protected readonly revoke = (token: TokenView) => this.install.revoke(token);

  /** The account whose token is being issued, by its name. */
  protected readonly issuingTo = signal<string | undefined>(undefined);

  protected readonly everythingGrantedTo = everythingGrantedTo;
  protected readonly issueTokenSaid = issueTokenSaid;
  protected readonly tokenSaid = tokenSaid;

  /** What leaving asks while a token's secret is on screen. */
  readonly leavingQuestion = computed(() => {
    const issued = this.install.issued();
    return issued
      ? issuedTokenLeavingQuestion(issued.account, issued.minted.token.name)
      : undefined;
  });

  ngOnInit(): Promise<void> {
    return this.install.load();
  }

  /** Closes the form on the token it issued, which is copied now or never. */
  protected showIssued() {
    this.issuingTo.set(undefined);
    afterNextRender(() => this.issuedStatement()?.nativeElement.focus(), {
      injector: this.injector,
    });
  }

  protected cancelIssuing(account: string) {
    this.issuingTo.set(undefined);
    afterNextRender(
      () =>
        this.issueButtons()
          .find(({ nativeElement }) => nativeElement.ariaLabel === issueTokenSaid(account))
          ?.nativeElement.focus(),
      { injector: this.injector },
    );
  }

  protected day(instant: string): string {
    return instant.slice(0, 10);
  }
}
