import { ChangeDetectionStrategy, Component, computed, input, signal } from '@angular/core';
import { components } from '@contract';
import { Snippet } from '@shared/snippet';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { HlmLabelImports } from '@spartan-ng/helm/label';
import { npmrcPublishLine, publishConfig, yarnrcPublishLine } from '../client-settings';

type ReachableView = components['schemas']['ReachableView'];

/** What npm, pnpm and Yarn publish to a local repository with: the only one, or the one chosen. */
@Component({
  selector: 'vb-package-publishing',
  imports: [HlmInputImports, HlmLabelImports, Snippet],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'flex flex-col gap-3' },
  template: `
    @if (repositories().length > 1) {
      <div class="flex max-w-xs flex-col gap-1">
        <label hlmLabel for="npm-publishing" i18n>npm repository to publish to</label>
        <select hlmInput #choice id="npm-publishing" (change)="chosen.set(choice.value)">
          @for (offered of repositories(); track offered.repository) {
            <option [value]="offered.repository" [selected]="offered === publishedTo()">
              {{ offered.repository }}
            </option>
          }
        </select>
      </div>
    }
    <h3 class="text-sm font-semibold" i18n>
      To publish to <span class="font-mono">{{ publishedTo().repository }}</span>
    </h3>
    <p class="text-sm" i18n>npm, pnpm and Yarn 1 also need this line in .npmrc:</p>
    <vb-snippet [text]="npmrcPublishLine(url())" names="the .npmrc line to publish" i18n-names />
    <p class="text-sm" i18n>
      The package names where it is published in package.json, which is committed and which every
      client reads, Yarn 2 and later too:
    </p>
    <vb-snippet [text]="publishConfig(url())" names="the publishConfig" i18n-names />
    <p class="text-sm" i18n>Yarn 2 and later also reads this line in .yarnrc.yml:</p>
    <vb-snippet
      [text]="yarnrcPublishLine(url())"
      names="the .yarnrc.yml line to publish"
      i18n-names
    />
  `,
})
export class PackagePublishing {
  /** The local npm repositories the server says the token may publish to, at least one. */
  public readonly repositories = input.required<readonly ReachableView[]>();

  protected readonly npmrcPublishLine = npmrcPublishLine;
  protected readonly publishConfig = publishConfig;
  protected readonly yarnrcPublishLine = yarnrcPublishLine;

  protected readonly chosen = signal<string | undefined>(undefined);

  protected readonly publishedTo = computed(
    () =>
      this.repositories().find(({ repository }) => repository === this.chosen()) ??
      this.repositories()[0],
  );

  protected readonly url = computed(() => this.publishedTo().clientUrl ?? '');
}
