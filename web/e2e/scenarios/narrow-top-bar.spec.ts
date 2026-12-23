import { pushedImage } from '../fixtures/registry';
import { signInAsOperator } from '../principal';
import { applyDeclaration, expect, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';
const LONG = 'scenarios/atopbarlongrepositorynamewithnowheretobreakatall';

for (const colorScheme of ['light', 'dark'] as const) {
  test(`every control of the top bar is whole and can be tapped, 320 px wide, in the ${colorScheme} theme`, async ({
    page,
  }) => {
    applyDeclaration(`${LONG};read=${OPERATOR};write=${OPERATOR}`);
    await page.setViewportSize({ width: 320, height: 800 });
    await page.emulateMedia({ colorScheme });
    await page.goto('/login');
    await signInAsOperator(page);
    await expect(page.getByRole('button', { name: `Signed in as ${OPERATOR}` })).toBeVisible();
    const digest = await pushedImage(page.request, OPERATOR, LONG, 'latest', []);
    await page.goto(`/supply/artefacts/${digest}`);
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible();

    const controls = await page
      .locator('header')
      .first()
      .evaluate((header) => {
        const width = document.documentElement.clientWidth;
        return Array.from(header.querySelectorAll<HTMLElement>('a, button'))
          .filter((control) => control.getClientRects().length > 0)
          .map((control) => {
            const { left, right, top, bottom } = control.getBoundingClientRect();
            const hit = document.elementFromPoint((left + right) / 2, (top + bottom) / 2);
            return {
              name: control.getAttribute('aria-label') ?? control.textContent?.trim() ?? '',
              isWhole: left >= 0 && right <= width,
              isTappable: hit !== null && control.contains(hit),
            };
          });
      });
    expect(controls.filter(({ isWhole, isTappable }) => !isWhole || !isTappable)).toEqual([]);
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= document.documentElement.clientWidth,
      ),
    ).toBe(true);
  });
}
