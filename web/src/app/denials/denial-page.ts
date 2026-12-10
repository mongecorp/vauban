import { HttpErrorResponse } from '@angular/common/http';
import { inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { expanded } from '@core/api-home/uri-template';
import { firstValueFrom } from 'rxjs';
import { DenialsService } from './denials.service';

type DenialView = components['schemas']['DenialView'];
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

  readonly denial = signal<DenialView | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);
  readonly waiverRefusal = signal<Problem | undefined>(undefined);
  readonly isWaived = signal(false);

  /** Reads the denial at the address the home's template gives for `reference`. */
  async load(reference: string): Promise<void> {
    const template = this.home.affordances().denial;
    if (!template) {
      return;
    }
    try {
      const href = expanded(template.href, { reference });
      this.denial.set(await firstValueFrom(this.server.read(template.method, href)));
    } catch (refusal) {
      this.refusal.set(problemOf(refusal));
    }
  }

  /** Grants the waiver the denial offers, its prefill completed by why and until which day. */
  async waive(justification: string, expiresOn: string): Promise<void> {
    const offered = this.denial()?.links.waive;
    if (!offered) {
      return;
    }
    try {
      await firstValueFrom(
        this.server.waive(offered, {
          ...offered.prefill,
          justification,
          expiresAt: `${expiresOn}T00:00:00Z`,
        }),
      );
      this.waiverRefusal.set(undefined);
      this.isWaived.set(true);
    } catch (refusal) {
      this.waiverRefusal.set(problemOf(refusal));
    }
  }
}

function problemOf(refusal: unknown): Problem {
  const problem = refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
  return problem?.detail ? problem : UNAVAILABLE;
}
