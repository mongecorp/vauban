import AxeBuilder from '@axe-core/playwright';
import { Page } from '@playwright/test';

/**
 * The WCAG 2.1 AA violations on the page once its animations have finished or been cancelled,
 * one line each: a dialog still fading in reads as low contrast. One that never ends, as a
 * placeholder's pulse, is not waited for.
 */
export async function accessibilityViolations(page: Page): Promise<string[]> {
  await page.evaluate(async () => {
    await new Promise((frame) => requestAnimationFrame(() => requestAnimationFrame(frame)));
    const ending = document
      .getAnimations()
      .filter((each) => each.effect?.getComputedTiming().endTime !== Infinity);
    await Promise.all(ending.map((each) => each.finished.catch(() => undefined)));
  });
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  return results.violations.map((v) => `${v.id} (${v.nodes.length}) — ${v.help}`);
}
