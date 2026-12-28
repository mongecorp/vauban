import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { Session } from '@core/session/session';
import { spoken } from '@shared/spoken';
import { firstValueFrom } from 'rxjs';
import { FrameState } from '../shell/frame-state';
import { GetStartedService } from './get-started.service';

type GettingStartedView = components['schemas']['GettingStartedView'];
type Problem = components['schemas']['Problem'];

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`Get started is unavailable for now. Try again in a moment.`,
  status: 503,
};

const REGISTRY_PLACEHOLDER = '<registry>';
const FIRST_REPOSITORY = 'released';

/** How far the install has come from a fresh install to an informed decision. */
@Injectable()
export class InstallProgress {
  private readonly server = inject(GetStartedService);
  private readonly home = inject(ApiHome);
  private readonly session = inject(Session);
  private readonly frame = inject(FrameState, { optional: true });
  private readonly read = signal<GettingStartedView | undefined>(undefined);

  readonly refusal = signal<Problem | undefined>(undefined);

  readonly steps = computed(() => this.read()?.steps);

  /** Whether each step is done, in the order they are taken. */
  readonly built = computed(() => {
    const steps = this.steps();
    return (
      steps && [
        steps.isRepositoryCreated,
        steps.isArtefactPushed,
        steps.isCompositionReviewed,
        steps.isPolicySet,
        steps.isEnforcementTurnedOn,
      ]
    );
  });

  readonly isNothingToSetUp = computed(
    () => !this.home.affordances().gettingStarted && !this.home.isUnreadable(),
  );

  readonly isReading = computed(() => !this.isNothingToSetUp() && !this.read() && !this.refusal());

  /** How far behind event delivery is, said only while it is past its threshold. */
  readonly deliveryBehind = computed(() => {
    const outbox = this.read()?.outbox;
    if (!outbox?.isBreaching || outbox.ageSeconds === null || outbox.ageSeconds === undefined) {
      return undefined;
    }
    const age = spoken(outbox.ageSeconds);
    const threshold = spoken(outbox.thresholdSeconds);
    return $localize`Composition is behind: the outbox is ${age}:age: behind, past its ${threshold}:threshold: threshold. This step ticks once delivery catches up.`;
  });

  readonly done = computed(() => Object.values(this.steps() ?? {}).filter(Boolean).length);

  readonly of = computed(() => Object.keys(this.steps() ?? {}).length);

  readonly principal = computed(() => {
    const state = this.session.state();
    return state.status === 'authenticated' ? state.view.principal.name : '';
  });

  readonly canGetAToken = computed(() => {
    const state = this.session.state();
    return state.status === 'authenticated' && !!state.view.affordances.tokens;
  });

  readonly declaration = computed(
    () =>
      `${FIRST_REPOSITORY};read=${this.principal()};write=${this.principal()};set-policy=${this.principal()}`,
  );

  readonly login = computed(() => `docker login ${this.registry()} -u ${this.principal()}`);

  readonly push = computed(() => `docker push ${this.registry()}/${FIRST_REPOSITORY}:<tag>`);

  async load(): Promise<void> {
    const offered = this.home.affordances().gettingStarted;
    if (!offered) {
      if (this.home.isUnreadable()) {
        this.refusal.set(UNAVAILABLE);
      }
      return;
    }
    try {
      this.read.set(await firstValueFrom(this.server.read(offered)));
      this.frame?.followGettingStarted({ done: this.done(), of: this.of() });
    } catch (refusal) {
      this.refusal.set(problemOf(refusal));
    }
  }

  private registry(): string {
    return this.read()?.registry ?? REGISTRY_PLACEHOLDER;
  }
}

function problemOf(refusal: unknown): Problem {
  const problem = refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
  return problem?.detail ? problem : UNAVAILABLE;
}
