import { ChangeDetectionStrategy, Component, computed, input, signal } from '@angular/core';
import { components } from '@contract';
import { Snippet } from '@shared/snippet';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { HlmLabelImports } from '@spartan-ng/helm/label';
import { cargoNamedRegistry, cargoReplacingCratesIo } from '../client-settings';
import { repositoryOffered } from '../words';

type ReachableView = components['schemas']['ReachableView'];

/** What points Cargo at the repository chosen: in place of crates.io, or as a registry of its own name. */
@Component({
  selector: 'vb-cargo-client',
  imports: [HlmInputImports, HlmLabelImports, Snippet],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'flex flex-col gap-3' },
  template: `
    <div class="flex max-w-xs flex-col gap-1">
      <label hlmLabel for="cargo-repository" i18n>Cargo repository</label>
      <select hlmInput #choice id="cargo-repository" (change)="chosen.set(choice.value)">
        @for (offered of repositories(); track offered.repository) {
          <option [value]="offered.repository" [selected]="offered === pointedAt()">
            {{ repositoryOffered(offered.repository, offered.kind) }}
          </option>
        }
      </select>
    </div>
    @if (pointedAt().kind === 'remote') {
      <h3 class="text-sm font-semibold" i18n>Cargo, in place of crates.io: .cargo/config.toml</h3>
      <vb-snippet
        [text]="cargoReplacingCratesIo(url())"
        names="the crates.io replacement"
        i18n-names
      />
      <p class="text-sm" i18n>
        Cargo reads the token from
        <code class="font-mono wrap-anywhere">CARGO_REGISTRIES_VAUBAN_TOKEN</code>.
      </p>
    }
    <h3 class="text-sm font-semibold" i18n>Cargo, as a named registry: .cargo/config.toml</h3>
    <vb-snippet [text]="cargoNamedRegistry(url())" names="the named registry" i18n-names />
    <p class="text-sm" i18n>
      A dependency asks for it with
      <code class="font-mono wrap-anywhere">registry = "vauban-private"</code>, and Cargo reads the
      token from <code class="font-mono wrap-anywhere">CARGO_REGISTRIES_VAUBAN_PRIVATE_TOKEN</code>.
    </p>
    <p class="text-muted-foreground text-sm" i18n>
      Private crates belong in a registry of their own name, never in the one that replaces
      crates.io.
    </p>
  `,
})
export class CargoClient {
  /** The Cargo repositories a client may be pointed at, at least one. */
  public readonly repositories = input.required<readonly ReachableView[]>();

  protected readonly cargoReplacingCratesIo = cargoReplacingCratesIo;
  protected readonly cargoNamedRegistry = cargoNamedRegistry;
  protected readonly repositoryOffered = repositoryOffered;

  protected readonly chosen = signal<string | undefined>(undefined);

  protected readonly pointedAt = computed(
    () =>
      this.repositories().find(({ repository }) => repository === this.chosen()) ??
      this.repositories()[0],
  );

  protected readonly url = computed(() => this.pointedAt().clientUrl ?? '');
}
