import { ChangeDetectionStrategy, Component, computed, inject, OnInit } from '@angular/core';
import { FreshProof } from '@core/fresh-proof/fresh-proof';
import { FreshProofDialog } from '@shared/fresh-proof-dialog';
import { Refusal } from '@shared/refusal';
import { MintForm } from './components/mint-form';
import { Snippet } from './components/snippet';
import { TokenRow } from './components/token-row';
import { OwnTokens } from './own-tokens.service';

/** Get set up: mint a token, copy the login that uses it, see what it reaches. */
@Component({
  selector: 'vb-get-set-up',
  imports: [FreshProofDialog, MintForm, Refusal, Snippet, TokenRow],
  providers: [FreshProof, OwnTokens],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="flex max-w-3xl flex-col gap-8 p-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold">Get set up</h1>
        <p class="text-muted-foreground">
          Create a token, copy the login that uses it, and see what it reaches.
        </p>
      </header>
      @if (own.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (own.tokens(); as tokens) {
        <section aria-labelledby="create" class="flex flex-col gap-3">
          <h2 id="create" class="text-muted-foreground text-xs font-semibold uppercase">
            1 · Create a token
          </h2>
          <vb-mint-form [offered]="tokens.affordances.mint" [reachable]="tokens.reachable" />
          @if (own.minted(); as minted) {
            <div class="flex flex-col gap-2 rounded-md border p-4">
              <p class="font-medium">{{ minted.token.name }} — shown once, here, now</p>
              <vb-snippet [text]="minted.secret" [names]="'the token ' + minted.token.name" />
              <p class="text-muted-foreground text-sm">Leaving this page loses it.</p>
            </div>
          }
        </section>
        <section aria-labelledby="use" class="flex flex-col gap-3">
          <h2 id="use" class="text-muted-foreground text-xs font-semibold uppercase">2 · Use it</h2>
          <vb-snippet [text]="login()" names="the docker login command" />
          <p class="text-muted-foreground text-sm">Paste the token when it asks for a password.</p>
          @if (!tokens.registry) {
            <p class="text-muted-foreground text-sm">
              The operator has not named where registry clients log in.
            </p>
          }
        </section>
        <section aria-labelledby="reach" class="flex flex-col gap-3">
          <h2 id="reach" class="text-muted-foreground text-xs font-semibold uppercase">
            3 · What you can reach
          </h2>
          <ul class="divide-y rounded-md border">
            @for (reachable of tokens.reachable; track reachable.repository) {
              <li class="flex justify-between gap-3 p-3 text-sm">
                <span>{{ reachable.repository }}</span>
                <span class="text-muted-foreground">{{ reachable.actions.join(' ') }}</span>
              </li>
            } @empty {
              <li class="text-muted-foreground p-3 text-sm">No repository yet.</li>
            }
          </ul>
        </section>
        <section aria-labelledby="your-tokens" class="flex flex-col gap-3">
          <h2 id="your-tokens" class="text-muted-foreground text-xs font-semibold uppercase">
            Your tokens
          </h2>
          <ul class="divide-y rounded-md border">
            @for (token of tokens.tokens; track token.id) {
              <li><vb-token-row [token]="token" /></li>
            } @empty {
              <li class="text-muted-foreground p-3 text-sm">No token yet.</li>
            }
          </ul>
        </section>
      }
      <vb-fresh-proof-dialog
        [asked]="own.proof.asked()"
        [refusal]="own.proof.refusal()"
        (code)="own.proof.proveWithCode($event)"
        (passkey)="own.proof.proveWithPasskey()"
        (cancelled)="own.proof.cancel()"
      />
    </section>
  `,
})
export class GetSetUp implements OnInit {
  protected readonly own = inject(OwnTokens);

  protected readonly login = computed(
    () => `docker login ${this.own.tokens()?.registry ?? '<registry>'} -u ${this.own.principal()}`,
  );

  ngOnInit(): Promise<void> {
    return this.own.load();
  }
}
