import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { Session } from '@core/session/session';
import { firstValueFrom } from 'rxjs';
import { GetStartedService } from './get-started.service';

type GettingStartedView = components['schemas']['GettingStartedView'];

const REGISTRY_PLACEHOLDER = '<registry>';
const FIRST_REPOSITORY = 'released';

/** How far the install has come from a fresh install to an informed decision. */
@Injectable()
export class InstallProgress {
  private readonly server = inject(GetStartedService);
  private readonly home = inject(ApiHome);
  private readonly session = inject(Session);
  private readonly read = signal<GettingStartedView | undefined>(undefined);
  private readonly isRefused = signal(false);

  readonly steps = computed(() => this.read()?.steps);

  readonly isNothingToSetUp = computed(
    () => this.isRefused() || !this.home.affordances().gettingStarted,
  );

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
    () => `${FIRST_REPOSITORY};read=${this.principal()};write=${this.principal()}`,
  );

  readonly login = computed(() => `docker login ${this.registry()} -u ${this.principal()}`);

  readonly push = computed(() => `docker push ${this.registry()}/${FIRST_REPOSITORY}:<tag>`);

  async load(): Promise<void> {
    const offered = this.home.affordances().gettingStarted;
    if (!offered) {
      return;
    }
    try {
      this.read.set(await firstValueFrom(this.server.read(offered)));
    } catch {
      this.isRefused.set(true);
    }
  }

  private registry(): string {
    return this.read()?.registry ?? REGISTRY_PLACEHOLDER;
  }
}
