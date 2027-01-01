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
import { NgTemplateOutlet } from '@angular/common';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { signPlus } from '@shared/signs';
import { HlmTooltip } from '@spartan-ng/helm/tooltip';
import { components } from '@contract';
import { FreshProof } from '@core/fresh-proof/fresh-proof';
import { FreshProofDialog } from '@shared/fresh-proof-dialog';
import { KeepsSecret, ShowsASecret } from '@shared/leave-guard';
import { Refusal } from '@shared/refusal';
import { Snippet } from '@shared/snippet';
import { FitsTheWindow } from '@shared/dialog-fit';
import { TableImports } from '@shared/table';
import { HlmDialogImports } from '@spartan-ng/helm/dialog';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { AccountToken } from './components/account-token';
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
    AccountToken,
    FitsTheWindow,
    HlmDialogImports,
    HlmTooltip,
    NgIcon,
    NgTemplateOutlet,
    TableImports,
  ],
  providers: [FreshProof, InstallServiceAccounts, provideIcons({ signPlus })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section vbPage class="gap-6">
      <header class="flex flex-wrap items-start justify-between gap-4">
        <div class="flex flex-1 basis-80 flex-col gap-1">
          <h1 class="page-title" i18n>Service accounts</h1>
          <p class="text-muted-foreground text-sm" i18n>
            Principals that hold grants and tokens for automation, and never sign in.
          </p>
        </div>
        @if (install.accounts()) {
          <button hlmBtn type="button" (click)="isCreating.set(true)" i18n>
            Create a service account
          </button>
        }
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
        @if (accounts.serviceAccounts.length === 0 && accounts.outOfUse.length === 0) {
          <p class="ruled text-muted-foreground border-b pt-4! pb-3 text-sm" i18n>
            No service account yet. A pipeline that pulls or pushes gets one here, with a token of
            its own.
          </p>
        } @else {
          <div
            class="relative overflow-x-auto"
            role="region"
            aria-label="Service accounts and their tokens"
            i18n-aria-label
            tabindex="0"
          >
            <table vbTable class="min-w-208">
              <thead vbTableHead>
                <tr>
                  <th vbHeaderCell scope="col" class="w-64" i18n>Account</th>
                  <th vbHeaderCell scope="col" class="w-44" i18n>Token</th>
                  <th vbHeaderCell scope="col" i18n>Reaches</th>
                  <th vbHeaderCell scope="col" class="w-44" i18n>Expires</th>
                  <th vbHeaderCell scope="col" class="w-10 pr-0!">
                    <span class="sr-only" i18n>Actions</span>
                  </th>
                </tr>
              </thead>
              @for (account of accounts.serviceAccounts; track account.name) {
                @let held = install.tokens()[account.name];
                @let issued = issuedTo(account.name);
                <tbody vbTableBody class="[&>tr:last-child>*]:border-input">
                  @if (issued) {
                    <tr>
                      <ng-container
                        *ngTemplateOutlet="
                          accountCell;
                          context: { $implicit: account, rows: (held?.tokens?.length ?? 0) + 1 }
                        "
                      />
                      <td colspan="4" class="border-b py-3">
                        <div
                          class="flex flex-col gap-2 shown-once p-4"
                          [vbKeepsSecret]="leavingQuestion()"
                        >
                          <p #issuedStatement tabindex="-1" class="font-medium break-all" i18n>
                            {{ account.name }} / {{ issued.token.name }} — shown once, here, now
                          </p>
                          <vb-snippet
                            [text]="issued.secret"
                            [names]="tokenSaid(issued.token.name)"
                          />
                          <p class="text-muted-foreground text-sm" i18n>
                            Expires {{ day(issued.token.expiresAt) }}. Leaving this page loses it,
                            and the page asks before you leave.
                          </p>
                        </div>
                      </td>
                    </tr>
                  }
                  @for (token of held?.tokens; track token.id) {
                    <tr
                      vbAccountToken
                      [token]="token"
                      [unnarrowed]="everythingGrantedTo(account.name)"
                      [revoking]="revoke"
                    >
                      @if ($first && !issued) {
                        <ng-container
                          *ngTemplateOutlet="
                            accountCell;
                            context: { $implicit: account, rows: held?.tokens?.length }
                          "
                        />
                      }
                    </tr>
                  } @empty {
                    @if (!issued) {
                      <tr>
                        <ng-container
                          *ngTemplateOutlet="accountCell; context: { $implicit: account, rows: 1 }"
                        />
                        <td vbItemCell colspan="4" class="text-muted-foreground">
                          @if (held) {
                            <ng-container i18n>No token yet.</ng-container>
                          }
                        </td>
                      </tr>
                    }
                  }
                </tbody>
              }
              @for (name of accounts.outOfUse; track name) {
                <tbody vbTableBody>
                  <tr>
                    <th vbItemCell scope="rowgroup" class="border-input text-muted-foreground">
                      <span class="line-clamp-1 text-base font-semibold break-all">{{ name }}</span>
                      <span class="block text-xs" i18n>out of use</span>
                    </th>
                    <td vbItemCell colspan="4" class="border-input text-muted-foreground" i18n>
                      The access declaration no longer lists it, and its tokens are refused. Listed
                      again, it needs new ones.
                    </td>
                  </tr>
                </tbody>
              }
            </table>
            <ng-template #accountCell let-account let-rows="rows">
              <th
                scope="rowgroup"
                [attr.rowspan]="rows"
                class="border-input border-b pr-4 align-top font-normal"
              >
                <div class="flex h-16 items-center justify-between gap-2">
                  <span class="min-w-0">
                    <span class="line-clamp-1 text-base font-semibold break-all">{{
                      account.name
                    }}</span>
                    @if (account.isDeclared) {
                      <span class="text-muted-foreground block text-xs" i18n
                        >in the access declaration</span
                      >
                    }
                  </span>
                  <button
                    #issueButton
                    hlmBtn
                    variant="ghost"
                    size="icon"
                    type="button"
                    hlmTooltip="Issue a token"
                    i18n-hlmTooltip
                    [attr.aria-label]="issueTokenSaid(account.name)"
                    (click)="issuingTo.set(account.name)"
                  >
                    <ng-icon name="signPlus" aria-hidden="true" />
                  </button>
                </div>
              </th>
            </ng-template>
          </div>
        }
        <hlm-dialog [state]="isCreating() ? 'open' : 'closed'" (closed)="isCreating.set(false)">
          <ng-template hlmDialogPortal>
            <hlm-dialog-content vbFitsTheWindow>
              <hlm-dialog-header>
                <h2 hlmDialogTitle i18n>Create a service account</h2>
              </hlm-dialog-header>
              <vb-create-service-account (created)="isCreating.set(false)" />
            </hlm-dialog-content>
          </ng-template>
        </hlm-dialog>
        @for (account of accounts.serviceAccounts; track account.name) {
          @if (issuingTo() === account.name && install.tokens()[account.name]; as held) {
            <hlm-dialog [state]="'open'" (closed)="cancelIssuing(account.name)">
              <ng-template hlmDialogPortal>
                <hlm-dialog-content [showCloseButton]="false" vbFitsTheWindow>
                  <hlm-dialog-header>
                    <h2 hlmDialogTitle>{{ issueTokenSaid(account.name) }}</h2>
                  </hlm-dialog-header>
                  <vb-issue-token
                    [account]="account"
                    [reachable]="held.reachable"
                    (issued)="showIssued()"
                    (cancelled)="cancelIssuing(account.name)"
                  />
                </hlm-dialog-content>
              </ng-template>
            </hlm-dialog>
          }
        }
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

  protected readonly isCreating = signal(false);

  /** The account whose token is being issued, by its name. */
  protected readonly issuingTo = signal<string | undefined>(undefined);

  protected readonly everythingGrantedTo = everythingGrantedTo;
  protected readonly issueTokenSaid = issueTokenSaid;
  protected readonly tokenSaid = tokenSaid;

  /** The token just issued to `account`, while its secret is on screen. */
  protected issuedTo(account: string) {
    const issued = this.install.issued();
    return issued?.account === account ? issued.minted : undefined;
  }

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
