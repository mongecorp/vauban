import { expect, Page } from '@playwright/test';

/** Where a landing on the overview ends, by the Get started state the frame's first read answers. */
export async function landingOf(page: Page, land: () => Promise<unknown>): Promise<string> {
  const frame = page.waitForResponse((answer) => new URL(answer.url()).pathname === '/api/frame');
  await land();
  const view = (await (await frame).json()) as { gettingStarted?: unknown };
  return view.gettingStarted ? '/supply/start' : '/supply';
}

/** Signs in through `land` and waits until the page it lands on is shown, its heading focused. */
export async function landed(page: Page, land: () => Promise<unknown>): Promise<string> {
  const landing = await landingOf(page, land);
  await expect(page).toHaveURL(landing);
  await expect(page.getByRole('heading', { level: 1 })).toBeFocused();
  return landing;
}
