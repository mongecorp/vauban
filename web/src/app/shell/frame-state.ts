import { DOCUMENT, inject, Injectable, signal } from '@angular/core';
import { Router } from '@angular/router';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { firstValueFrom } from 'rxjs';
import { FrameStateService } from './frame-state.service';
import { IN_PLACE } from './page-focus';

type FrameView = components['schemas']['FrameView'];
type GettingStarted = components['schemas']['GettingStarted'];

const POLL_INTERVAL_MS = 30_000;
const OVERVIEW = '/supply';
const GET_STARTED = '/supply/start';

/** What the frame shows around every screen, kept fresh while the page is visible. */
@Injectable()
export class FrameState {
  private readonly server = inject(FrameStateService);
  private readonly home = inject(ApiHome);
  private readonly document = inject(DOCUMENT);
  private readonly router = inject(Router);
  private readonly read = signal<FrameView | undefined>(undefined);
  private poll: ReturnType<typeof setInterval> | undefined;

  readonly view = this.read.asReadonly();

  start(): void {
    this.document.addEventListener('visibilitychange', this.followVisibility);
    this.followVisibility();
  }

  stop(): void {
    this.document.removeEventListener('visibilitychange', this.followVisibility);
    this.pause();
  }

  /** The progress Get started just read, so the rail beside it never says less. */
  followGettingStarted(progress: GettingStarted): void {
    this.read.update(
      (view) =>
        view && { ...view, gettingStarted: progress.done < progress.of ? progress : undefined },
    );
  }

  private readonly followVisibility = () => {
    this.pause();
    if (this.document.visibilityState === 'hidden') {
      return;
    }
    void this.refresh();
    this.poll = setInterval(() => void this.refresh(), POLL_INTERVAL_MS);
  };

  private pause(): void {
    clearInterval(this.poll);
    this.poll = undefined;
  }

  private async refresh(): Promise<void> {
    const offered = this.home.affordances().frame;
    if (!offered) {
      return;
    }
    try {
      const isLanding = this.read() === undefined;
      const view = await firstValueFrom(this.server.read(offered));
      this.read.set(view);
      if (isLanding) {
        await this.leadToGetStarted(view);
      }
    } catch {
      return;
    }
  }

  /** A landing on the overview goes to Get started while it is incomplete. */
  private async leadToGetStarted(view: FrameView): Promise<void> {
    if (view.gettingStarted && this.router.url === OVERVIEW) {
      await this.router.navigateByUrl(GET_STARTED, { replaceUrl: true, info: IN_PLACE });
    }
  }
}
