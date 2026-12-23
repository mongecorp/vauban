import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { Change, FreshProof, Send, Sent } from '@core/fresh-proof/fresh-proof';
import { firstValueFrom } from 'rxjs';
import { ServiceAccountsService } from './service-accounts.service';

type Affordance = components['schemas']['Affordance'];
type MintedTokenView = components['schemas']['MintedTokenView'];
type MintToken = components['schemas']['MintToken'];
type Problem = components['schemas']['Problem'];
type ServiceAccountsView = components['schemas']['ServiceAccountsView'];
type ServiceAccountView = components['schemas']['ServiceAccountView'];
type TokensView = components['schemas']['TokensView'];
type TokenView = components['schemas']['TokenView'];

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`The service accounts cannot be read for now. Try again in a moment.`,
  status: 503,
};

/** A token just issued to a service account, with its secret: held here only, shown once. */
export interface IssuedToken {
  readonly account: string;
  readonly minted: MintedTokenView;
}

/** The install's service accounts and their tokens, changed only as the server offers. */
@Injectable()
export class InstallServiceAccounts {
  private readonly server = inject(ServiceAccountsService);
  private readonly home = inject(ApiHome);
  readonly proof = inject(FreshProof);

  readonly accounts = signal<ServiceAccountsView | undefined>(undefined);
  /** The tokens of each account read so far, by its name. */
  readonly tokens = signal<Readonly<Record<string, TokensView>>>({});
  readonly issued = signal<IssuedToken | undefined>(undefined);
  /** The name of the token just revoked. */
  readonly revoked = signal<string | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);

  readonly isOffered = computed(
    () => !!this.home.affordances().serviceAccounts || this.home.isUnreadable(),
  );

  async load(): Promise<void> {
    if (this.home.isUnreadable()) {
      this.refusal.set(UNAVAILABLE);
      return;
    }
    const offered = this.home.affordances().serviceAccounts;
    if (!offered) {
      return;
    }
    const read = await this.send<ServiceAccountsView>(offered);
    if ('problem' in read) {
      this.refusal.set(read.problem);
      return;
    }
    this.accounts.set(read.answer);
    await Promise.all(read.answer.serviceAccounts.map((account) => this.readTokens(account)));
  }

  async create(name: string): Promise<Change<unknown> | undefined> {
    const offered = this.accounts()?.affordances.create;
    if (!offered) {
      return undefined;
    }
    const created = await this.change(
      offered,
      $localize`To create the service account ${name}:name:.`,
      { name },
    );
    if ('answer' in created) {
      await this.load();
    }
    return created;
  }

  async issue(account: ServiceAccountView, request: MintToken): Promise<Change<MintedTokenView>> {
    const issued = await this.change<MintedTokenView>(
      account.affordances.mintToken,
      $localize`To issue a token to ${account.name}:account:.`,
      request,
    );
    if ('answer' in issued) {
      this.issued.set({ account: account.name, minted: issued.answer });
      await this.readTokens(account);
    }
    return issued;
  }

  async revoke(token: TokenView): Promise<Problem | undefined> {
    const offered = token.affordances.revoke;
    if (!offered) {
      return undefined;
    }
    const sent = await this.send(offered);
    if ('problem' in sent) {
      return sent.problem;
    }
    this.revoked.set(token.name);
    const holder = this.accounts()?.serviceAccounts.find((account) =>
      this.tokens()[account.name]?.tokens.some((held) => held.id === token.id),
    );
    if (holder) {
      await this.readTokens(holder);
    }
    return undefined;
  }

  private async readTokens(account: ServiceAccountView): Promise<void> {
    const read = await this.send<TokensView>(account.affordances.tokens);
    if ('problem' in read) {
      this.refusal.set(read.problem);
      return;
    }
    this.tokens.update((tokens) => ({ ...tokens, [account.name]: read.answer }));
  }

  private change<T>(offered: Affordance, change: string, body: object): Promise<Change<T>> {
    return this.proof.change<T>(this.send, offered, change, body);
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
