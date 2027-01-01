import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { Sent } from '@core/fresh-proof/fresh-proof';
import { Consequence } from '@shared/grant-form';
import { firstValueFrom } from 'rxjs';
import { WaiversService } from './waivers.service';

type Affordance = components['schemas']['Affordance'];
type ConsequenceView = components['schemas']['ConsequenceView'];
type ConsiderWaiver = components['schemas']['ConsiderWaiver'];
type GrantWaiver = components['schemas']['GrantWaiver'];
type Problem = components['schemas']['Problem'];
type WaiversView = components['schemas']['WaiversView'];
type WaiverView = components['schemas']['WaiverView'];

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`The waiver register is unavailable for now. Try again in a moment.`,
  status: 503,
};

/** The waivers the caller may read, granted and revoked only as the server offers. */
@Injectable()
export class WaiverRegister {
  private readonly server = inject(WaiversService);
  private readonly home = inject(ApiHome);

  /** The register's first page, with what it counts and offers. */
  readonly register = signal<WaiversView | undefined>(undefined);
  /** The waivers in force read so far, the next to expire first. */
  readonly inForce = signal<readonly WaiverView[]>([]);
  readonly moreInForce = signal<Affordance | undefined>(undefined);
  /** The ended waivers read so far, the last to end first; undefined until asked for. */
  readonly ended = signal<readonly WaiverView[] | undefined>(undefined);
  readonly moreEnded = signal<Affordance | undefined>(undefined);
  readonly isReadingMore = signal(false);
  readonly refusal = signal<Problem | undefined>(undefined);
  /** What the waiver being asked for would suppress, once the server has counted it. */
  readonly consequence = signal<Consequence | undefined>(undefined);
  readonly grantRefusal = signal<Problem | undefined>(undefined);
  readonly isReviewing = signal(false);
  readonly isGranting = signal(false);

  readonly isKept = computed(() => !!this.home.affordances().waivers || this.home.isUnreadable());
  /** No waiver was ever granted here. */
  readonly isEmpty = computed(() => {
    const register = this.register();
    return !!register && register.inForceCount + register.endedCount === 0;
  });

  /** Reads the register through the link the API home offers. */
  async load(): Promise<void> {
    const offered = this.home.affordances().waivers;
    if (!offered) {
      if (this.home.isUnreadable()) {
        this.refusal.set(UNAVAILABLE);
      }
      return;
    }
    const read = await this.send<WaiversView>(offered);
    if ('problem' in read) {
      this.refusal.set(read.problem);
      return;
    }
    this.register.set(read.answer);
    this.inForce.set(read.answer.waivers);
    this.moreInForce.set(read.answer.next ?? undefined);
  }

  /** Reads the ended waivers from the last to end. */
  async readEnded(): Promise<void> {
    const offered = this.register()?.affordances.ended;
    if (!offered) {
      return;
    }
    const page = await this.readPage(offered);
    if (page) {
      this.ended.set(page.waivers);
      this.moreEnded.set(page.next ?? undefined);
    }
  }

  async showMoreInForce(): Promise<void> {
    const page = await this.readMore(this.moreInForce());
    if (page) {
      this.inForce.update((shown) => [...shown, ...page.waivers]);
      this.moreInForce.set(page.next ?? undefined);
    }
  }

  async showMoreEnded(): Promise<void> {
    const page = await this.readMore(this.moreEnded());
    if (page) {
      this.ended.update((shown) => [...(shown ?? []), ...page.waivers]);
      this.moreEnded.set(page.next ?? undefined);
    }
  }

  /** Asks what the waiver would suppress, before anything is granted. */
  async consider(offered: Affordance, waiver: ConsiderWaiver): Promise<void> {
    this.grantRefusal.set(undefined);
    this.isReviewing.set(true);
    const sent = await this.send<ConsequenceView>(offered, waiver);
    this.isReviewing.set(false);
    if ('problem' in sent) {
      this.grantRefusal.set(sent.problem);
      return;
    }
    this.consequence.set({
      waiver,
      covers: sent.answer.covers,
      moreCovered: sent.answer.moreCovered,
      leavesOut: sent.answer.leavesOut,
      suppressedFindings: sent.answer.suppressedFindings,
    });
  }

  /** Forgets the counted consequence: the waiver asked for has changed. */
  change(): void {
    this.consequence.set(undefined);
  }

  /** Grants the waiver; whether it is, as a refusal stays with the form. */
  async grant(offered: Affordance, waiver: GrantWaiver): Promise<boolean> {
    this.isGranting.set(true);
    const sent = await this.send<WaiverView>(offered, waiver);
    this.isGranting.set(false);
    if ('problem' in sent) {
      this.grantRefusal.set(sent.problem);
      return false;
    }
    this.grantRefusal.set(undefined);
    this.consequence.set(undefined);
    await this.load();
    return true;
  }

  async revoke(waiver: WaiverView): Promise<Sent<null> | undefined> {
    const offered = waiver.revoke;
    if (!offered) {
      return undefined;
    }
    const sent = await this.send<null>(offered);
    if ('answer' in sent) {
      this.inForce.update((shown) => shown.filter(({ id }) => id !== waiver.id));
      this.register.update(
        (register) =>
          register && {
            ...register,
            inForceCount: register.inForceCount - 1,
            endedCount: register.endedCount + 1,
          },
      );
    }
    return sent;
  }

  private async readMore(next: Affordance | undefined): Promise<WaiversView | undefined> {
    if (!next || this.isReadingMore()) {
      return undefined;
    }
    this.isReadingMore.set(true);
    const page = await this.readPage(next);
    this.isReadingMore.set(false);
    return page;
  }

  private async readPage(offered: Affordance): Promise<WaiversView | undefined> {
    const read = await this.send<WaiversView>(offered);
    this.refusal.set('problem' in read ? read.problem : undefined);
    return 'answer' in read ? read.answer : undefined;
  }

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
