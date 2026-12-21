import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Page } from '@playwright/test';

/** What a screen reader says once nothing particular to one run is left in it. */
export function steady(spoken: string): string {
  return spoken
    .replace(/sha256:[0-9a-f]{64}/g, 'sha256:…')
    .replace(/\bdn_[0-9a-z]+/g, 'dn_…')
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/g, '…')
    .replace(/\b[0-9a-f]{12,}\b/g, '…')
    .replace(/\b\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2})?)?( UTC|Z)?\b/g, '<moment>')
    .replace(/\b(alex|jordan|robin|journeys)-\d+\b/g, '$1-<n>')
    .replace(/\d+/g, '<n>');
}

/** More steps than any container holds: a walk that takes them all never came back to its start. */
const MOST_STEPS = 2000;

/** The virtual screen reader, as a script the page can run. */
function virtualScreenReader(): string {
  const bundle = readFileSync(
    join(require.resolve('@guidepup/virtual-screen-reader'), '../../esm/index.browser.js'),
    'utf8',
  );
  return bundle.replace(
    /export\{(\w+\$?) as Virtual,(\w+\$?) as virtual\};/,
    'window.virtualScreenReader=$2;',
  );
}

/**
 * Walks `container` from its start to its end as a screen reader user moving to each next item
 * does, and answers what was said along the way, steadied.
 */
export async function heardThrough(page: Page, container: string): Promise<string[]> {
  if (!(await page.evaluate(() => 'virtualScreenReader' in window))) {
    await page.addScriptTag({ type: 'module', content: virtualScreenReader() });
    await page.waitForFunction(() => 'virtualScreenReader' in window);
  }
  const spoken = await page.evaluate(
    async ({ selector, MOST_STEPS }) => {
      const reader = (window as unknown as { virtualScreenReader: VirtualScreenReader })
        .virtualScreenReader;
      await reader.start({ container: document.querySelector(selector)! });
      const first = await reader.lastSpokenPhrase();
      for (let step = 0; step < MOST_STEPS; step++) {
        await reader.next();
        if ((await reader.lastSpokenPhrase()) === first) {
          break;
        }
      }
      const log = await reader.spokenPhraseLog();
      await reader.stop();
      return log.slice(0, -1);
    },
    { selector: container, MOST_STEPS },
  );
  return spoken.map(steady);
}

interface VirtualScreenReader {
  start(options: { container: Element }): Promise<void>;
  next(): Promise<void>;
  lastSpokenPhrase(): Promise<string>;
  spokenPhraseLog(): Promise<string[]>;
  stop(): Promise<void>;
}
