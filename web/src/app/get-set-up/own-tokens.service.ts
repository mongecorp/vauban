import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { FreshProof, Send, Sent } from '@core/fresh-proof/fresh-proof';
import { Session } from '@core/session/session';
import { firstValueFrom } from 'rxjs';
import { GetSetUpService } from './get-set-up.service';

type Affordance = components['schemas']['Affordance'];
type MintToken = components['schemas']['MintToken'];
type MintedTokenView = components['schemas']['MintedTokenView'];
type PersonalTokensView = components['schemas']['PersonalTokensView'];
type Problem = components['schemas']['Problem'];
type ReachableView = components['schemas']['ReachableView'];
type ScopeEntry = components['schemas']['ScopeEntry'];
type TokenReachView = components['schemas']['TokenReachView'];
type TokenView = components['schemas']['TokenView'];

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`Your tokens are unavailable for now. Try again in a moment.`,
  status: 503,
};

/** The caller's own tokens, minted and revoked only as the server offers. */
@Injectable()
export class OwnTokens {
  private readonly server = inject(GetSetUpService);
  private readonly session = inject(Session);
  /** The mint held while the server asks the second factor to be proven again. */
  readonly proof = inject(FreshProof);

  readonly tokens = signal<PersonalTokensView | undefined>(undefined);
  /** The token just minted, with its secret: held here only, never stored or logged. */
  readonly minted = signal<MintedTokenView | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);
  /** What the token being created would reach, as the server last answered for its scope. */
  readonly reach = signal<ReachableView[] | undefined>(undefined);
  private latestPreview = 0;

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
    const changed = await this.proof.change<MintedTokenView>(
      this.send,
      offered,
      $localize`To create a token.`,
      request,
    );
    if ('isCancelled' in changed) {
      return undefined;
    }
    if ('problem' in changed) {
      return changed.problem;
    }
    this.minted.set(changed.answer);
    await this.load();
    return undefined;
  }

  /** Asks the server what a token narrowed to `scope` would reach, where it offers to say. */
  async previewReach(scope: ScopeEntry[]): Promise<void> {
    const offered = this.tokens()?.affordances.previewReach;
    if (!offered) {
      return;
    }
    const asked = ++this.latestPreview;
    const previewed = await this.send<TokenReachView>(offered, scope.length > 0 ? { scope } : {});
    if (asked !== this.latestPreview) {
      return;
    }
    if ('answer' in previewed) {
      this.reach.set(previewed.answer.reachable);
    }
  }

  async revoke(token: TokenView): Promise<Problem | undefined> {
    const offered = token.affordances.revoke;
    if (!offered) {
      return undefined;
    }
    const sent = await this.send<null>(offered);
    if ('problem' in sent) {
      return sent.problem;
    }
    await this.load();
    return undefined;
  }

  private readonly send: Send = async <T>(offered: Affordance, body?: object): Promise<Sent<T>> => {
    try {
      return { answer: await firstValueFrom(this.server.follow<T>(offered, body)) };
    } catch (refusal) {
      const problem =
        refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
      return { problem: problem?.detail ? problem : UNAVAILABLE };
    }
  };
}
