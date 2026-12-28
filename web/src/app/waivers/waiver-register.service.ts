import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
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

/** What the server answered a request: its payload, or the problem it refused it with. */
export type Sent<T> = { readonly answer: T } | { readonly problem: Problem };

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

  readonly register = signal<WaiversView | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);
  /** What the waiver being asked for would suppress, once the server has counted it. */
  readonly consequence = signal<Consequence | undefined>(undefined);
  readonly grantRefusal = signal<Problem | undefined>(undefined);
  readonly isReviewing = signal(false);
  readonly isGranting = signal(false);
  /** Whether the last waiver asked for was granted, until another is asked for. */
  readonly isGranted = signal(false);

  readonly isKept = computed(() => !!this.home.affordances().waivers || this.home.isUnreadable());
  /** No waiver was ever granted here. */
  readonly isEmpty = computed(() => this.register()?.waivers.length === 0);
  readonly expiring = computed(() => this.standing('expiring'));
  readonly inForce = computed(() => this.standing('in-force'));
  readonly ended = computed(() =>
    (this.register()?.waivers ?? []).filter(
      (waiver) => !['expiring', 'in-force'].includes(waiver.standing),
    ),
  );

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
  }

  /** Asks what the waiver would suppress, before anything is granted. */
  async consider(offered: Affordance, waiver: ConsiderWaiver): Promise<void> {
    this.grantRefusal.set(undefined);
    this.isGranted.set(false);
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

  async grant(offered: Affordance, waiver: GrantWaiver): Promise<void> {
    this.isGranting.set(true);
    const sent = await this.send<WaiverView>(offered, waiver);
    this.isGranting.set(false);
    if ('problem' in sent) {
      this.grantRefusal.set(sent.problem);
      return;
    }
    this.grantRefusal.set(undefined);
    this.consequence.set(undefined);
    this.isGranted.set(true);
    await this.load();
  }

  async revoke(waiver: WaiverView): Promise<Problem | undefined> {
    const offered = waiver.revoke;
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

  private standing(standing: WaiverView['standing']): WaiverView[] {
    return (this.register()?.waivers ?? []).filter((waiver) => waiver.standing === standing);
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
