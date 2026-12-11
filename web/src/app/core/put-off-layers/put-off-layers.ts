import { Injectable, signal } from '@angular/core';
import { components } from '@contract';

type DegradedLayer = components['schemas']['DegradedLayer'];

/** Where the layers put off for this browser session are kept. */
const PUT_OFF_KEY = 'vauban.put-off-layers';

/** The degraded layers whose banner the person put off for this browser session. */
@Injectable({ providedIn: 'root' })
export class PutOffLayers {
  readonly layers = signal<readonly DegradedLayer[]>(remembered());

  putOff(layer: DegradedLayer): void {
    this.remember([...this.layers(), layer]);
  }

  /** Forgets the layers no longer degraded, so a new episode shows its banner again. */
  keepOnly(degraded: readonly DegradedLayer[]): void {
    this.remember(this.layers().filter((layer) => degraded.includes(layer)));
  }

  private remember(layers: readonly DegradedLayer[]): void {
    this.layers.set(layers);
    try {
      sessionStorage.setItem(PUT_OFF_KEY, JSON.stringify(layers));
    } catch {
      return;
    }
  }
}

function remembered(): readonly DegradedLayer[] {
  try {
    const kept: unknown = JSON.parse(sessionStorage.getItem(PUT_OFF_KEY) ?? '[]');
    return Array.isArray(kept) ? (kept as DegradedLayer[]) : [];
  } catch {
    return [];
  }
}
