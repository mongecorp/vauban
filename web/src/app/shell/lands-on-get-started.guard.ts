import { inject } from '@angular/core';
import { CanActivateFn, RedirectCommand, Router } from '@angular/router';
import { ApiHome } from '@core/api-home/api-home';
import { firstValueFrom } from 'rxjs';
import { FrameStateService } from './frame-state.service';

const GET_STARTED = '/supply/start';

/**
 * A landing on the overview from outside the frame goes to Get started while it is incomplete,
 * before the overview shows; a return to the overview from within the frame stays there.
 */
export const landsOnGetStartedWhileIncomplete: CanActivateFn = async () => {
  const router = inject(Router);
  const offered = inject(ApiHome).affordances().frame;
  const server = inject(FrameStateService);
  if (!offered || isInTheFrame(router)) {
    return true;
  }
  try {
    const view = await firstValueFrom(server.read(offered));
    return view.gettingStarted
      ? new RedirectCommand(router.parseUrl(GET_STARTED), { replaceUrl: true })
      : true;
  } catch {
    return true;
  }
};

function isInTheFrame(router: Router): boolean {
  return router.parseUrl(router.url).root.children['primary']?.segments[0]?.path === 'supply';
}
