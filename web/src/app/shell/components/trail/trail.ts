import { ChangeDetectionStrategy, Component, computed, inject } from '@angular/core';
import { takeUntilDestroyed, toSignal } from '@angular/core/rxjs-interop';
import {
  ActivatedRouteSnapshot,
  NavigationEnd,
  NavigationStart,
  Router,
  RouterLink,
} from '@angular/router';
import { filter, map, startWith } from 'rxjs';
import { TrailName } from '../../trail-name';

interface Crumb {
  readonly label: string;
  readonly path: string;
}

/** The screen's place under its application, from each route's `trail` data, the last crumb as
 * the screen names itself once it knows. */
@Component({
  selector: 'vb-trail',
  imports: [RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <nav aria-label="Breadcrumb" i18n-aria-label>
      <ol class="text-muted-foreground flex items-center gap-1.5 text-[12.5px]">
        @for (crumb of crumbs(); track $index; let last = $last) {
          <li class="flex items-center gap-1.5">
            @if (last) {
              <span class="text-foreground" aria-current="page">{{ crumb.label }}</span>
            } @else {
              <a class="hover:text-foreground" [routerLink]="crumb.path">{{ crumb.label }}</a>
              <span aria-hidden="true">/</span>
            }
          </li>
        }
      </ol>
    </nav>
  `,
})
export class Trail {
  private readonly router = inject(Router);
  private readonly trailName = inject(TrailName);

  private readonly routed = toSignal(
    this.router.events.pipe(
      filter((event) => event instanceof NavigationEnd),
      startWith(null),
      map(() => crumbsOf(this.router.routerState.snapshot.root)),
    ),
    { initialValue: [] },
  );

  protected readonly crumbs = computed(() => {
    const crumbs = this.routed();
    const named = this.trailName.name();
    const last = crumbs.at(-1);
    return named && last ? [...crumbs.slice(0, -1), { ...last, label: named }] : crumbs;
  });

  constructor() {
    this.router.events
      .pipe(
        filter((event) => event instanceof NavigationStart),
        takeUntilDestroyed(),
      )
      .subscribe(() => this.trailName.name.set(undefined));
  }
}

function crumbsOf(route: ActivatedRouteSnapshot): Crumb[] {
  const crumbs: Crumb[] = [];
  let path = '';
  for (let current: ActivatedRouteSnapshot | null = route; current; current = current.firstChild) {
    const segments = current.url.map((segment) => segment.path).join('/');
    path = segments ? `${path}/${segments}` : path;
    const label = current.routeConfig?.data?.['trail'];
    if (typeof label === 'string') {
      crumbs.push({ label, path: path || '/' });
    }
  }
  return crumbs;
}
