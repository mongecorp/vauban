import { Page } from '@playwright/test';

/** Where a landing on the overview ends, by the Get started state the frame's first read answers. */
export async function landingOf(page: Page, land: () => Promise<unknown>): Promise<string> {
  const frame = page.waitForResponse((answer) => new URL(answer.url()).pathname === '/api/frame');
  await land();
  const view = (await (await frame).json()) as { gettingStarted?: unknown };
  return view.gettingStarted ? '/supply/start' : '/supply';
}
