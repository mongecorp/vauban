import { HttpErrorResponse } from '@angular/common/http';
import { inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { firstValueFrom } from 'rxjs';
import { DenialService } from './denial.service';

type DenialView = components['schemas']['DenialView'];
type Problem = components['schemas']['Problem'];

const UNSERVED: Problem = {
  type: 'about:blank',
  detail: 'This install serves no denials.',
  status: 404,
};

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: 'Denials cannot be read for now. Try again in a moment.',
  status: 503,
};

/** One refusal, reached by expanding the template the API home offers. */
@Injectable()
export class DenialReading {
  private readonly server = inject(DenialService);
  private readonly home = inject(ApiHome);

  readonly denial = signal<DenialView | undefined>(undefined);
  readonly problem = signal<Problem | undefined>(undefined);

  async load(reference: string): Promise<void> {
    const template = this.home.affordances().denial;
    if (!template) {
      this.problem.set(UNSERVED);
      return;
    }
    try {
      this.denial.set(await firstValueFrom(this.server.read(expand(template.href, { reference }))));
    } catch (refusal) {
      const problem =
        refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
      this.problem.set(problem?.detail ? problem : UNAVAILABLE);
    }
  }
}

/** RFC 6570 simple expansion: each `{name}` becomes its value, percent-encoded. */
function expand(template: string, values: Record<string, string>): string {
  return template.replace(/\{(\w+)\}/g, (_, name: string) =>
    encodeURIComponent(values[name] ?? ''),
  );
}
