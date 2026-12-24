import { ChangeDetectionStrategy, Component, computed, input, signal } from '@angular/core';
import { components } from '@contract';
import { Snippet } from '@shared/snippet';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { HlmLabelImports } from '@spartan-ng/helm/label';
import { gradlePublishing, mavenDistribution } from '../client-settings';

type ReachableView = components['schemas']['ReachableView'];

/** What Maven and Gradle publish to a local repository with: the only one, or the one chosen. */
@Component({
  selector: 'vb-maven-publishing',
  imports: [HlmInputImports, HlmLabelImports, Snippet],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'flex flex-col gap-3' },
  template: `
    @if (repositories().length > 1) {
      <div class="flex max-w-xs flex-col gap-1">
        <label hlmLabel for="maven-publishing" i18n>Maven repository to publish to</label>
        <select hlmInput #choice id="maven-publishing" (change)="chosen.set(choice.value)">
          @for (offered of repositories(); track offered.repository) {
            <option [value]="offered.repository" [selected]="offered === publishedTo()">
              {{ offered.repository }}
            </option>
          }
        </select>
      </div>
      <p class="text-sm" i18n>
        These name where <code class="font-mono">mvn deploy</code> and
        <code class="font-mono">gradle publish</code> send what you build; the settings above are
        for downloading.
      </p>
    } @else {
      <p class="text-sm" i18n>
        Publish to <span class="font-mono">{{ publishedTo().repository }}</span>, the local Maven
        repository this token may write to. The settings above are for downloading; these name where
        <code class="font-mono">mvn deploy</code> and
        <code class="font-mono">gradle publish</code> send what you build.
      </p>
    }
    <h3 class="text-sm font-semibold" i18n>Maven: publishing in pom.xml</h3>
    <vb-snippet
      [text]="mavenDistribution(url())"
      names="the distributionManagement for pom.xml"
      i18n-names
    />
    <h3 class="text-sm font-semibold" i18n>Gradle: publishing in build.gradle.kts</h3>
    <vb-snippet
      [text]="gradlePublishing(url(), principal())"
      names="the publishing block for build.gradle.kts"
      i18n-names
    />
    <p class="text-sm" i18n>
      The build also needs Gradle’s <code class="font-mono">maven-publish</code> plugin, in its
      <code class="font-mono">plugins</code> block.
    </p>
  `,
})
export class MavenPublishing {
  /** The local Maven repositories the server says the token may publish to, at least one. */
  public readonly repositories = input.required<readonly ReachableView[]>();
  /** Whom Gradle signs in as; Maven reads it from its settings. */
  public readonly principal = input.required<string>();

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
