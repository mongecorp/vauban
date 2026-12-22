import { effect, inject, Signal } from '@angular/core';
import { ActivatedRoute, Router } from '@angular/router';

/** Keeps the filters in force in the address, so sharing or reloading it opens the same list. */
export function keepInAddress(filters: Signal<object>): void {
  const router = inject(Router);
  const relativeTo = inject(ActivatedRoute);
  effect(() => {
    const queryParams = Object.fromEntries(
      Object.entries(filters()).map(([name, value]) => [name, value || null]),
    );
    void router.navigate([], {
      relativeTo,
      queryParams,
      queryParamsHandling: 'merge',
      replaceUrl: true,
    });
  });
}
