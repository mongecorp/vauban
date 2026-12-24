import { Locator } from '@playwright/test';
import { landed } from '../landing';
import { signInAsOperator } from '../principal';
import { expect, test } from './scenario';

const OPERATOR = process.env['VAUBAN_BOOTSTRAP_PRINCIPAL'] ?? '';

/** The outline drawn around `item`, and the ring colour, both as the browser computes them. */
function outlineAndRing(item: Locator) {
  return item.evaluate((element) => {
    const probe = document.createElement('span');
    probe.style.color = 'var(--ring)';
    document.body.append(probe);
    const ring = getComputedStyle(probe).color;
    probe.remove();
    const { outlineStyle, outlineWidth, outlineColor } = getComputedStyle(element);
    return { outlineStyle, outlineWidth, outlineColor, ring };
  });
}

for (const colorScheme of ['light', 'dark'] as const) {
  test(`the menu item the keyboard rests on is outlined in the ring colour in the ${colorScheme} theme`, async ({
    page,
  }) => {
    await page.emulateMedia({ colorScheme });
    await page.goto('/login');
    await landed(page, () => signInAsOperator(page));
    const account = page.getByRole('button', { name: `Signed in as ${OPERATOR}` });

    await account.focus();
    await page.keyboard.press('Enter');
    await expect(page.getByRole('menu')).toBeVisible();
    await page.keyboard.press('ArrowDown');

    const focused = page.locator('[role="menuitem"]:focus');
    await expect(focused).toBeVisible();
    const { outlineStyle, outlineWidth, outlineColor, ring } = await outlineAndRing(focused);
    expect(outlineStyle).toBe('solid');
    expect(outlineWidth).toBe('2px');
    expect(outlineColor).toBe(ring);
  });
}
