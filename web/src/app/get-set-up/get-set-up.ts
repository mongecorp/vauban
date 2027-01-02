import {
  afterRenderEffect,
  ChangeDetectionStrategy,
  Component,
  computed,
  ElementRef,
  inject,
  LOCALE_ID,
  OnInit,
  viewChild,
} from '@angular/core';
import { components } from '@contract';
import { FreshProof } from '@core/fresh-proof/fresh-proof';
import { Drawing } from '@shared/drawing';
import { FreshProofDialog } from '@shared/fresh-proof-dialog';
import { KeepsSecret, ShowsASecret } from '@shared/leave-guard';
import { Refusal } from '@shared/refusal';
import { CargoClient } from './components/cargo-client';
import { MavenPublishing } from './components/maven-publishing';
import { MintForm } from './components/mint-form';
import { PackageClients } from './components/package-clients';
import { PackagePublishing } from './components/package-publishing';
import { Snippet } from '@shared/snippet';
import { TableImports } from '@shared/table';
import { TokenRow } from '@shared/token-row';
import { OwnTokens } from './own-tokens.service';
import { tokenLeavingQuestion } from './words';
import { Page } from '@shared/page';

type ClientEcosystem = components['schemas']['ClientEcosystemView'];
type ReachableView = components['schemas']['ReachableView'];
type TokenView = components['schemas']['TokenView'];

/** Get set up: mint a token, copy the login that uses it, see what it reaches. */
@Component({
  selector: 'vb-get-set-up',
  imports: [
    Page,
    CargoClient,
    Drawing,
    FreshProofDialog,
    KeepsSecret,
    MavenPublishing,
    MintForm,
    PackageClients,
    PackagePublishing,
    Refusal,
    Snippet,
    TableImports,
    TokenRow,
  ],
  providers: [FreshProof, OwnTokens],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'flex flex-1' },
  template: `
    <section vbPage reading class="min-w-0 flex-1 gap-8">
      <header class="flex flex-col gap-1">
        <h1 class="page-title" i18n>Get set up</h1>
        <p class="text-muted-foreground text-sm" i18n>
          Create a token, copy the login that uses it, and see what it reaches.
        </p>
      </header>
      @if (own.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (own.tokens(); as tokens) {
        <section aria-labelledby="create" class="flex flex-col gap-3">
          <h2 id="create" class="section-title" i18n>1 · Create a token</h2>
          <vb-mint-form [offered]="tokens.affordances.mint" [reachable]="tokens.reachable" />
          @if (own.minted(); as minted) {
            <div class="flex flex-col gap-2 shown-once p-4" [vbKeepsSecret]="leavingQuestion()">
              <p #mintedStatement tabindex="-1" class="font-medium" i18n>
                {{ minted.token.name }} — shown once, here, now
              </p>
              <vb-snippet [text]="minted.secret" [names]="shownSecret()!" />
              <p class="text-muted-foreground text-sm" i18n>
                Leaving this page loses it, and the page asks before you leave.
              </p>
            </div>
          }
        </section>
        <section aria-labelledby="use" class="flex flex-col gap-3">
          <h2 id="use" class="section-title" i18n>2 · Use it</h2>
          @if (givesDocker()) {
            <h3 class="text-sm font-semibold" i18n>Docker and other OCI clients</h3>
            <vb-snippet [text]="login()" names="the docker login command" i18n-names />
            <p class="text-muted-foreground text-sm" i18n>
              Paste the token when it asks for a password.
            </p>
          }
          @if (!tokens.registry) {
            <p class="text-muted-foreground text-sm" i18n>
              The operator has not named where registry clients log in.
            </p>
          } @else if (
            !givesDocker() && !givesPackageClients() && cargoRepositories().length === 0
          ) {
            <p class="text-sm" i18n>This token reaches no repository a client can be pointed at.</p>
          }
          @if (npmRepositories().length > 0) {
            <vb-package-clients
              [ecosystem]="'npm'"
              [repositories]="npmRepositories()"
              [principal]="own.principal()"
            />
          }
          @if (npmPublishable().length > 0) {
            <vb-package-publishing [repositories]="npmPublishable()" />
          }
          @if (mavenRepositories().length > 0) {
            <vb-package-clients
              [ecosystem]="'maven'"
              [repositories]="mavenRepositories()"
              [principal]="own.principal()"
            />
          }
          @if (mavenPublishable().length > 0) {
            <vb-maven-publishing
              [repositories]="mavenPublishable()"
              [principal]="own.principal()"
            />
          }
          @if (givesPackageClients()) {
            <p class="text-sm" i18n>
              These read the token from <code class="font-mono">VAUBAN_TOKEN</code>, so it never
              sits in a file: set it to the token above in the shell or CI job that runs them.
            </p>
          }
          @if (cargoRepositories().length > 0) {
            <vb-cargo-client [repositories]="cargoRepositories()" />
          }
        </section>
        <section aria-labelledby="reach" class="flex flex-col gap-3">
          <h2 id="reach" class="section-title" i18n>3 · What this token will reach</h2>
          <ul class="ruled item-list divide-y border-b">
            @for (reachable of reached(); track reachable.repository) {
              <li class="flex items-center justify-between gap-3 text-sm">
                <span class="min-w-0 wrap-anywhere">{{ reachable.repository }}</span><span
                  class="sr-only"
                  >:&ngsp;</span
                >
                <span class="text-muted-foreground shrink-0">{{
                  reachable.actions.join(' ')
                }}</span>
              </li>
            } @empty {
              <li class="text-muted-foreground text-sm" i18n>No repository yet.</li>
            }
          </ul>
          <p role="status" class="sr-only">{{ reachSaid() }}</p>
        </section>
        <section class="flex flex-col gap-3">
          <h2 id="your-tokens" class="section-title" i18n>Your tokens</h2>
          <div
            class="relative overflow-x-auto"
            role="region"
            aria-labelledby="your-tokens"
            tabindex="0"
          >
            <table vbTable class="min-w-160">
              <thead vbTableHead>
                <tr>
                  <th vbHeaderCell scope="col" class="w-44" i18n>Token</th>
                  <th vbHeaderCell scope="col" i18n>Reaches</th>
                  <th vbHeaderCell scope="col" class="w-40" i18n>Expires</th>
                  <th vbHeaderCell scope="col" class="w-10 pr-0!">
                    <span class="sr-only" i18n>Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody vbTableBody>
                @for (token of tokens.tokens; track token.id) {
                  <tr
                    vbTokenRow
                    [token]="token"
                    unnarrowed="everything you may do"
                    i18n-unnarrowed
                    [revoking]="revoke"
                  ></tr>
                } @empty {
                  <tr>
                    <td vbCell colspan="4" class="text-muted-foreground" i18n>No token yet.</td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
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
    @if (own.tokens()?.tokens?.length === 0) {
      <vb-drawing
        name="key"
        class="mt-24 mr-10 ml-auto w-1/3 max-w-125 self-start max-[75rem]:hidden"
      />
    }
  `,
})
export class GetSetUp implements OnInit, ShowsASecret {
  private readonly mintedStatement = viewChild<ElementRef<HTMLElement>>('mintedStatement');

  protected readonly own = inject(OwnTokens);
  private readonly locale = inject(LOCALE_ID);

  /** The token whose secret is on screen, as its copy button names it. */
  protected readonly shownSecret = computed(() => {
    const minted = this.own.minted();
    return minted ? $localize`the token ${minted.token.name}:name:` : undefined;
  });

  /** What leaving asks while a token's secret is on screen. */
  readonly leavingQuestion = computed(() => {
    const minted = this.own.minted();
    return minted ? tokenLeavingQuestion(minted.token.name) : undefined;
  });

  protected readonly login = computed(
    () => `docker login ${this.own.tokens()?.registry ?? '<registry>'} -u ${this.own.principal()}`,
  );

  /** What the token being created would reach, as its scope is ticked. */
  protected readonly reached = computed(
    () => this.own.reach() ?? this.own.tokens()?.reachable ?? [],
  );
  /** What a narrowed token will reach, in one sentence, once the server has answered for its scope. */
  protected readonly reachSaid = computed(() => {
    const narrowed = this.own.reach();
    if (!narrowed) {
      return '';
    }
    if (narrowed.length === 0) {
      return $localize`:@@reach.none:This token will reach no repository.`;
    }
    const each = narrowed.map(
      ({ repository, actions }) =>
        $localize`:@@reach.one:${repository}:repository: (${this.listed(actions)}:actions:)`,
    );
    return $localize`:@@reach.said:This token will reach ${this.listed(each)}:repositories:.`;
  });
  /** The account reaches no repository yet, as on a fresh install: the token can be used once one exists. */
  protected readonly reachesNothingYet = computed(
    () => (this.own.tokens()?.reachable.length ?? 0) === 0,
  );
  protected readonly givesDocker = computed(
    () => this.reachesNothingYet() || this.reached().some(({ ecosystem }) => ecosystem === 'oci'),
  );
  protected readonly npmRepositories = computed(() => this.readableFrom('npm'));
  protected readonly mavenRepositories = computed(() => this.readableFrom('maven'));
  protected readonly cargoRepositories = computed(() => this.readableFrom('cargo'));
  protected readonly npmPublishable = computed(() => this.publishableTo('npm'));
  protected readonly mavenPublishable = computed(() => this.publishableTo('maven'));
  protected readonly givesPackageClients = computed(
    () => this.npmRepositories().length + this.mavenRepositories().length > 0,
  );

  protected readonly revoke = (token: TokenView) => this.own.revoke(token);

  private listed(items: string[]): string {
    return new Intl.ListFormat(this.locale, { type: 'conjunction' }).format(items);
  }

  constructor() {
    afterRenderEffect(() => {
      if (this.own.minted()) {
        this.mintedStatement()?.nativeElement.focus();
      }
    });
  }

  ngOnInit(): Promise<void> {
    return this.own.load();
  }

  /** The repositories of `ecosystem` the server says the token may publish to. */
  private publishableTo(ecosystem: ClientEcosystem): ReachableView[] {
    return this.reached().filter(
      (reached) => reached.ecosystem === ecosystem && reached.canPublish && !!reached.clientUrl,
    );
  }

  /** The repositories of `ecosystem` the token may read and a client may be pointed at. */
  private readableFrom(ecosystem: ClientEcosystem): ReachableView[] {
    return this.reached().filter(
      (reached) =>
        reached.ecosystem === ecosystem && reached.actions.includes('read') && !!reached.clientUrl,
    );
  }
}
