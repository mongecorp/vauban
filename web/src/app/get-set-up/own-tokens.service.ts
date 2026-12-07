import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { FreshProof, Send } from '@core/fresh-proof/fresh-proof';
import { Session } from '@core/session/session';
import { firstValueFrom } from 'rxjs';
import { GetSetUpService } from './get-set-up.service';

type Affordance = components['schemas']['Affordance'];
type MintToken = components['schemas']['MintToken'];
type MintedTokenView = components['schemas']['MintedTokenView'];
type PersonalTokensView = components['schemas']['PersonalTokensView'];
type Problem = components['schemas']['Problem'];
type TokenView = components['schemas']['TokenView'];

/** What the server answered a request: its payload, or the problem it refused it with. */
type Sent<T> = { readonly answer: T } | { readonly problem: Problem };

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: 'Your tokens are unavailable for now. Try again in a moment.',
  status: 503,
};

/** The caller's own tokens, minted and revoked only as the server offers. */
@Injectable()
export class OwnTokens {
  private readonly server = inject(GetSetUpService);
  private readonly session = inject(Session);
  readonly proof = inject(FreshProof);

  readonly tokens = signal<PersonalTokensView | undefined>(undefined);
  /** The token just minted, with its secret: held here only, never stored or logged. */
  readonly minted = signal<MintedTokenView | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);

  /** The principal a registry client logs in as. */
  readonly principal = computed(() => {
    const state = this.session.state();
    return state.status === 'authenticated' ? state.view.principal.name : '';
  });

  /** Reads the tokens through the affordance the session offers. */
  async load(): Promise<void> {
    const state = this.session.state();
    if (state.status !== 'authenticated') {
      return;
    }
    const read = await this.send<PersonalTokensView>(state.view.affordances.tokens);
    if ('problem' in read) {
      this.refusal.set(read.problem);
      return;
    }
    this.tokens.set(read.answer);
  }

  async mint(offered: Affordance, request: MintToken): Promise<Problem | undefined> {
    const sent = await this.proof.change<MintedTokenView>(
      this.sender,
      offered,
      `To create the token ${request.name}.`,
      request,
    );
    if ('isCancelled' in sent) {
      return undefined;
    }
    if ('problem' in sent) {
      return sent.problem;
    }
    this.minted.set(sent.answer);
    await this.load();
    return undefined;
  }

  async revoke(token: TokenView): Promise<Problem | undefined> {
    const offered = token.affordances.revoke;
    if (!offered) {
      return undefined;
    }
    const sent = await this.proof.change<null>(
      this.sender,
      offered,
      `To revoke the token ${token.name}.`,
    );
    if ('isCancelled' in sent) {
      return undefined;
    }
    if ('problem' in sent) {
      return sent.problem;
    }
    await this.load();
    return undefined;
  }

  private readonly sender: Send = (offered, body) => this.send(offered, body);

  private async send<T>(offered: Affordance, body?: object): Promise<Sent<T>> {
    try {
      return { answer: await firstValueFrom(this.server.follow<T>(offered, body)) };
    } catch (refusal) {
      const problem =
        refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
      return { problem: problem?.detail ? problem : UNAVAILABLE };
    }
  }
}
