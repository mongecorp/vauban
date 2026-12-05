import AxeBuilder from '@axe-core/playwright';
import { Page } from '@playwright/test';

/** The WCAG 2.1 AA violations on the page as it stands, one line each. */
export async function accessibilityViolations(page: Page): Promise<string[]> {
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  return results.violations.map((v) => `${v.id} (${v.nodes.length}) — ${v.help}`);
}
