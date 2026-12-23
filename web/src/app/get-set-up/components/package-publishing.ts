import { ChangeDetectionStrategy, Component, computed, input, signal } from '@angular/core';
import { components } from '@contract';
import { Snippet } from '@shared/snippet';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { HlmLabelImports } from '@spartan-ng/helm/label';
import {
  gradlePublishing,
  mavenDistribution,
  npmrcPublishLine,
  publishConfig,
  yarnrcPublishLine,
} from '../client-settings';

type ReachableView = components['schemas']['ReachableView'];

/** What an ecosystem's clients publish to a local repository with: the only one, or the one chosen. */
@Component({
  selector: 'vb-package-publishing',
  imports: [HlmInputImports, HlmLabelImports, Snippet],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'flex flex-col gap-3' },
  template: `
    @if (repositories().length > 1) {
      <div class="flex max-w-xs flex-col gap-1">
        <label hlmLabel [for]="ecosystem() + '-publishing'">
          @if (ecosystem() === 'npm') {
            <ng-container i18n>npm repository to publish to</ng-container>
          } @else {
            <ng-container i18n>Maven repository to deploy to</ng-container>
          }
        </label>
        <select
          hlmInput
          #choice
          [id]="ecosystem() + '-publishing'"
          (change)="chosen.set(choice.value)"
        >
          @for (offered of repositories(); track offered.repository) {
            <option [value]="offered.repository" [selected]="offered === publishedTo()">
              {{ offered.repository }}
            </option>
          }
        </select>
      </div>
    }
    @if (ecosystem() === 'npm') {
      <h3 class="text-sm font-semibold" i18n>
        To publish to <span class="font-mono">{{ publishedTo().repository }}</span>
      </h3>
      <p class="text-sm" i18n>npm, pnpm and Yarn 1 also need this line in .npmrc:</p>
      <vb-snippet [text]="npmrcPublishLine(url())" names="the .npmrc line to publish" i18n-names />
      <p class="text-sm" i18n>and the package names where it is published, in package.json:</p>
      <vb-snippet [text]="publishConfig(url())" names="the publishConfig" i18n-names />
      <p class="text-sm" i18n>Yarn 2 and later reads this line in .yarnrc.yml instead:</p>
      <vb-snippet
        [text]="yarnrcPublishLine(url())"
        names="the .yarnrc.yml line to publish"
        i18n-names
      />
    } @else {
      <h3 class="text-sm font-semibold" i18n>
        To deploy to <span class="font-mono">{{ publishedTo().repository }}</span>
      </h3>
      <p class="text-sm" i18n>Maven deploys with this in pom.xml, signed in by settings.xml:</p>
      <vb-snippet [text]="mavenDistribution(url())" names="the distributionManagement" i18n-names />
      <p class="text-sm" i18n>Gradle publishes with maven-publish and this in build.gradle.kts:</p>
      <vb-snippet
        [text]="gradlePublishing(url(), principal())"
        names="the Gradle publishing"
        i18n-names
      />
    }
  `,
})
export class PackagePublishing {
  public readonly ecosystem = input.required<'npm' | 'maven'>();
  /** The local repositories of the ecosystem the token may write to, at least one. */
  public readonly repositories = input.required<readonly ReachableView[]>();
  /** Whom the clients sign in as. */
  public readonly principal = input.required<string>();

  protected readonly npmrcPublishLine = npmrcPublishLine;
  protected readonly publishConfig = publishConfig;
  protected readonly yarnrcPublishLine = yarnrcPublishLine;
  protected readonly mavenDistribution = mavenDistribution;
  protected readonly gradlePublishing = gradlePublishing;

  protected readonly chosen = signal<string | undefined>(undefined);

  protected readonly publishedTo = computed(
    () =>
      this.repositories().find(({ repository }) => repository === this.chosen()) ??
      this.repositories()[0],
  );

  protected readonly url = computed(() => this.publishedTo().clientUrl ?? '');
}
