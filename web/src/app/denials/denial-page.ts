import { HttpErrorResponse } from '@angular/common/http';
import { DOCUMENT } from '@angular/common';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { expanded } from '@core/api-home/uri-template';
import { Consequence } from '@shared/grant-form';
import { DrawingName } from '@shared/drawing';
import { firstValueFrom } from 'rxjs';
import { DenialsService } from './denials.service';

type ConsiderWaiver = components['schemas']['ConsiderWaiver'];
type DenialView = components['schemas']['DenialView'];
type GrantWaiver = components['schemas']['GrantWaiver'];
type Problem = components['schemas']['Problem'];

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`The denial is unavailable for now. Try again in a moment.`,
  status: 503,
};

/** One refusal, resolved by its reference, and the waiver the server offers against it. */
@Injectable()
export class DenialPage {
  private readonly server = inject(DenialsService);
  private readonly home = inject(ApiHome);
  private readonly document = inject(DOCUMENT);

  readonly denial = signal<DenialView | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);
  /** The refusal in force now, where the artefact is refused again for another reason. */
  readonly nowInForce = signal<DenialView | undefined>(undefined);
  readonly waiverRefusal = signal<Problem | undefined>(undefined);
  readonly isWaived = signal(false);
  /** What the waiver the denial offers would suppress, once the server has counted it. */
  readonly consequence = signal<Consequence | undefined>(undefined);
  readonly isReviewing = signal(false);
  readonly isGranting = signal(false);

  /** The gate as the refusal leaves it: shut while it is refused, open once compliant, only drawn
   * up while nothing says. */
  readonly gate = computed<DrawingName | undefined>(() => {
    const denial = this.denial();
    if (!denial) {
      return undefined;
    }
    const standing = denial.standing;
    if (standing?.state === 'unknown') {
      return 'gate-unjudged';
    }
    if (standing?.state !== 'superseded' || standing.current.verdict === 'non-compliant') {
      return 'gate-refused';
    }
    return standing.current.verdict === 'compliant' ? 'gate-served' : 'gate-unjudged';
  });

  /** What to send whoever may waive: the reference, this page, and the refusal's facts. */
  readonly summary = computed(() => {
    const denial = this.denial();
    if (!denial) {
      return '';
    }
    const page = `${this.document.location.origin}/supply/denials/${denial.reference}`;
    return [
      denial.reference,
      page,
      denial.rule,
      denial.advisory,
      denial.component,
      denial.repository,
    ]
      .filter((line) => !!line)
      .join('\n');
  });

  /** Reads the denial at the address the home's template gives for `reference`. */
  async load(reference: string): Promise<void> {
    this.denial.set(undefined);
    this.nowInForce.set(undefined);
    this.refusal.set(undefined);
    this.waiverRefusal.set(undefined);
    this.consequence.set(undefined);
    this.isWaived.set(false);
    this.isReviewing.set(false);
    this.isGranting.set(false);
    const template = this.home.affordances().denial;
    if (!template) {
      if (this.home.isUnreadable()) {
        this.refusal.set(UNAVAILABLE);
      }
      return;
    }
    try {
      const href = expanded(template.href, { reference });
      const read = await firstValueFrom(this.server.read(template.method, href));
      this.denial.set(read);
      await this.follow(read);
    } catch (refusal) {
      this.refusal.set(problemOf(refusal));
    }
  }

  /** Reads the refusal now in force that `denial` names, if it is still the one shown. */
  private async follow(denial: DenialView): Promise<void> {
    const standing = denial.standing;
    const inForce = standing?.state === 'superseded' ? standing.current.denial : undefined;
    if (!inForce) {
      return;
    }
    try {
      const read = await firstValueFrom(this.server.read(inForce.method, inForce.href));
      if (this.denial() === denial) {
        this.nowInForce.set(read);
      }
    } catch {
      return;
    }
  }

  /** Asks what the waiver the denial offers would suppress, before it is granted. */
  async consider(waiver: ConsiderWaiver): Promise<void> {
    const considered = this.denial();
    const offered = considered?.links.consequence;
    if (!offered) {
      return;
    }
    const isStillOpen = () => this.denial() === considered;
    this.waiverRefusal.set(undefined);
    this.isReviewing.set(true);
    try {
      const counted = await firstValueFrom(this.server.consider(offered, waiver));
      if (!isStillOpen()) {
        return;
      }
      this.consequence.set({
        waiver,
        covers: counted.covers,
        moreCovered: counted.moreCovered,
        leavesOut: counted.leavesOut,
        suppressedFindings: counted.suppressedFindings,
      });
    } catch (refusal) {
      if (!isStillOpen()) {
        return;
      }
      this.waiverRefusal.set(problemOf(refusal));
    }
    this.isReviewing.set(false);
  }

  /** Forgets the counted consequence: the waiver asked for has changed. */
  change(): void {
    this.consequence.set(undefined);
  }

  /** Grants the waiver the denial offers, as considered, justified and dated. */
  async waive(waiver: GrantWaiver): Promise<void> {
    const waived = this.denial();
    const offered = waived?.links.waive;
    if (!offered) {
      return;
    }
    const isStillOpen = () => this.denial() === waived;
    this.isGranting.set(true);
    try {
      await firstValueFrom(this.server.waive(offered, waiver));
      if (!isStillOpen()) {
        return;
      }
      const again = await this.readAgain(waived);
      if (!isStillOpen()) {
        return;
      }
      this.waiverRefusal.set(undefined);
      this.isWaived.set(true);
      if (again) {
        this.denial.set(again);
        await this.follow(again);
      }
    } catch (refusal) {
      if (!isStillOpen()) {
        return;
      }
      this.waiverRefusal.set(problemOf(refusal));
    }
    this.isGranting.set(false);
  }

  /** `denial` read again where it was read, for its standing after a change; none if unread. */
  private async readAgain(denial: DenialView): Promise<DenialView | undefined> {
    const self = denial.links.self;
    if (!self) {
      return undefined;
    }
    try {
      return await firstValueFrom(this.server.read(self.method, self.href));
    } catch {
      return undefined;
    }
  }
}

function problemOf(refusal: unknown): Problem {
  const problem = refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
  return problem?.detail ? problem : UNAVAILABLE;
}
