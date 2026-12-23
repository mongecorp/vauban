import { Page } from '@playwright/test';
import { signInAsOperator } from '../principal';
import { ROUTES } from '../routes';
import { expect, test } from './scenario';

/** The routes a person reaches before signing in. */
const SIGNED_OUT_ROUTES: readonly string[] = ['/login', '/signup', '/join'];
/** Stops an action may take, a date field's parts among them: a walk past them never left the page. */
const STOPS_PER_ACTION = 4;

/** Where focus rests after one press of Tab, as the walk saw it. */
interface Stop {
  /** The element's walk mark, or `undefined` once focus left the page. */
  readonly mark: string | undefined;
  readonly said: string;
  readonly isFocusShown: boolean;
}

test.use({
  refusals: [
    `404 GET /api/artefacts/sha256%3A${'0'.repeat(64)}`,
    '404 GET /api/denials/dn_unknown',
  ],
});

/** Widgets a person enters with Tab once and moves through with the arrow keys. */
const COMPOSITES =
  '[role="tablist"], [role="radiogroup"], [role="menu"], [role="menubar"], [role="listbox"], [role="toolbar"], [role="tree"], [role="grid"]';

/**
 * Marks every action a person could take on the page as it shows now, with how it looks at rest
 * and the widget it moves within, if any; answers how many it marked.
 */
function markActionsShown(page: Page): Promise<number> {
  return page.evaluate((composites) => {
    const actionable =
      'a[href], button, input, select, textarea, summary, [tabindex]:not([tabindex="-1"]), [contenteditable="true"]';
    const shown = [...document.querySelectorAll<HTMLElement>(actionable)].filter(
      (element) =>
        !element.matches(':disabled') &&
        !element.closest('[inert], [aria-hidden="true"]') &&
        element.checkVisibility({ visibilityProperty: true, opacityProperty: true }),
    );
    shown.forEach((element, at) => {
      const composite = element.closest<HTMLElement>(composites);
      const radios = element.matches('input[type="radio"]') && (element as HTMLInputElement).name;
      element.dataset['walk'] = `${at}`;
      element.dataset['walkResting'] = getComputedStyle(element).boxShadow;
      if (composite) {
        composite.dataset['walkComposite'] ??= `${at}`;
      }
      element.dataset['walkWithin'] = radios
        ? `radios ${radios}`
        : (composite?.dataset['walkComposite'] ?? '');
    });
    return shown.length;
  }, COMPOSITES);
}

/** The actions marked that Tab never reached, nor any other action of the widget they move within. */
function actionsNeverReached(page: Page, reached: (string | undefined)[]): Promise<string[]> {
  return page.evaluate((reached) => {
    const marked = [...document.querySelectorAll<HTMLElement>('[data-walk]')];
    const entered = new Set(
      marked
        .filter((element) => reached.includes(element.dataset['walk']))
        .map((element) => element.dataset['walkWithin'])
        .filter(Boolean),
    );
    return marked
      .filter((element) => !reached.includes(element.dataset['walk']))
      .filter((element) => !entered.has(element.dataset['walkWithin']))
      .map((element) => element.outerHTML.slice(0, 120));
  }, reached);
}

/** Presses `key` once and answers where focus came to rest. */
async function stepped(page: Page, key: 'Tab' | 'Shift+Tab'): Promise<Stop> {
  await page.keyboard.press(key);
  return page.evaluate(async () => {
    const focused = document.activeElement as HTMLElement | null;
    if (!focused || focused === document.body) {
      return { mark: undefined, said: 'left the page', isFocusShown: true };
    }
    focused.dataset['walk'] ??= 'shown later';
    const isShown = () => {
      const style = getComputedStyle(focused);
      const hasOutline = style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0;
      const hasRing =
        style.boxShadow !== 'none' && style.boxShadow !== focused.dataset['walkResting'];
      return hasOutline || hasRing;
    };
    if (!isShown()) {
      const settling = focused
        .getAnimations()
        .filter((animation) => animation.effect?.getComputedTiming().iterations !== Infinity);
      await Promise.all(settling.map((animation) => animation.finished));
    }
    const said =
      focused.getAttribute('aria-label') ??
      focused.textContent?.trim().replace(/\s+/g, ' ').slice(0, 60) ??
      '';
    return {
      mark: focused.dataset['walk'],
      said: `${focused.tagName.toLowerCase()} “${said || focused.getAttribute('placeholder') || focused.id}”`,
      isFocusShown: isShown(),
    };
  });
}

/** Presses `key` until focus leaves the page, or until `most` stops show it never will. */
async function walked(page: Page, key: 'Tab' | 'Shift+Tab', most: number): Promise<Stop[]> {
  const stops: Stop[] = [];
  while (stops.length < most) {
    const stop = await stepped(page, key);
    stops.push(stop);
    if (stop.mark === undefined) {
      return stops;
    }
  }
  return stops;
}

/** The stops where focus came to an element, leaving out the native parts of one it was already on. */
function entered(stops: Stop[]): Stop[] {
  return stops.filter((stop, at) => stop.mark !== stops[at - 1]?.mark);
}

/** Opens `route` and waits until it has read what it shows. */
async function opened(page: Page, route: string): Promise<void> {
  await page.goto(route);
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
  await page.waitForLoadState('networkidle');
}

/** Brings focus back to the top of the document, whatever the page focused when it opened. */
async function fromTheTop(page: Page): Promise<void> {
  await page.evaluate(() => {
    const start = document.createElement('span');
    start.tabIndex = -1;
    document.body.prepend(start);
    start.focus();
    start.remove();
  });
}

for (const colorScheme of ['light', 'dark'] as const) {
  for (const route of ROUTES) {
    test(`${route} is walked by keyboard alone in the ${colorScheme} theme`, async ({
      page,
    }, testInfo) => {
      await page.emulateMedia({ colorScheme });
      if (!SIGNED_OUT_ROUTES.includes(route)) {
        await page.goto('/login');
        await signInAsOperator(page);
        await expect(page.getByRole('button', { name: /^Signed in as / })).toBeVisible();
      }
      await opened(page, route);
      const most = STOPS_PER_ACTION * (await markActionsShown(page)) + 1;

      await fromTheTop(page);
      const forward = await walked(page, 'Tab', most);
      await testInfo.attach(`focus order, ${colorScheme}`, {
        body: forward.map((stop) => stop.said).join('\n'),
        contentType: 'text/plain',
      });
      const backward = await walked(page, 'Shift+Tab', most);

      expect(forward.at(-1)?.mark, 'Tab leaves the page').toBeUndefined();
      expect(backward.at(-1)?.mark, 'Shift+Tab leaves the page').toBeUndefined();
      expect(
        entered(forward)
          .filter((stop) => !stop.isFocusShown)
          .map((stop) => stop.said),
        'stops that do not show focus',
      ).toEqual([]);
      expect(
        await actionsNeverReached(
          page,
          forward.map((stop) => stop.mark),
        ),
        'actions Tab never reaches',
      ).toEqual([]);
      expect(
        await page.locator('[tabindex]:not([tabindex="-1"]):not([tabindex="0"])').count(),
        'elements ordered by a positive tabindex',
      ).toBe(0);
    });
  }
}
