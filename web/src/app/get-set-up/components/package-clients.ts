import { ChangeDetectionStrategy, Component, computed, input, signal } from '@angular/core';
import { components } from '@contract';
import { Snippet } from '@shared/snippet';
import { HlmInputImports } from '@spartan-ng/helm/input';
import { HlmLabelImports } from '@spartan-ng/helm/label';
import { gradleRepository, mavenSettings, npmrcLines, yarnrcLines } from '../client-settings';
import { repositoryOffered } from '../words';

type ReachableView = components['schemas']['ReachableView'];

/** What points an ecosystem's clients at one repository: the only virtual one, or the one chosen. */
@Component({
  selector: 'vb-package-clients',
  imports: [HlmInputImports, HlmLabelImports, Snippet],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'flex flex-col gap-3' },
  template: `
    @if (onlyVirtual(); as named) {
      @if (ecosystem() === 'npm') {
        <p class="text-sm" i18n>
          npm, pnpm and Yarn read through <span class="font-mono">{{ named.repository }}</span>, the
          one virtual npm repository this token reaches.
        </p>
      } @else {
        <p class="text-sm" i18n>
          Maven and Gradle read through <span class="font-mono">{{ named.repository }}</span>, the
          one virtual Maven repository this token reaches.
        </p>
      }
    } @else {
      <div class="flex max-w-xs flex-col gap-1">
        <label hlmLabel [for]="ecosystem() + '-repository'">
          @if (ecosystem() === 'npm') {
            <ng-container i18n>npm repository</ng-container>
          } @else {
            <ng-container i18n>Maven repository</ng-container>
          }
        </label>
        <select
          hlmInput
          #choice
          [id]="ecosystem() + '-repository'"
          (change)="chosen.set(choice.value)"
        >
          @for (offered of repositories(); track offered.repository) {
            <option [value]="offered.repository" [selected]="offered === pointedAt()">
              {{ repositoryOffered(offered.repository, offered.kind) }}
            </option>
          }
        </select>
      </div>
    }
    @if (ecosystem() === 'npm') {
      <h3 class="text-sm font-semibold" i18n>npm, pnpm and Yarn 1: .npmrc</h3>
      <vb-snippet [text]="npmrcLines(url())" names="the .npmrc lines" i18n-names />
      <p class="text-sm" i18n>Yarn 1 also needs this line:</p>
      <vb-snippet [text]="'always-auth=true'" names="the Yarn 1 line" i18n-names />
      <h3 class="text-sm font-semibold" i18n>Yarn 2 and later: .yarnrc.yml</h3>
      <vb-snippet [text]="yarnrcLines(url())" names="the .yarnrc.yml lines" i18n-names />
    } @else {
      <h3 class="text-sm font-semibold" i18n>Maven: ~/.m2/settings.xml</h3>
      <vb-snippet [text]="mavenSettings(url(), principal())" names="the settings.xml" i18n-names />
      <h3 class="text-sm font-semibold" i18n>Gradle: settings.gradle.kts</h3>
      <vb-snippet
        [text]="gradleRepository(url(), principal())"
        names="the Gradle repository"
        i18n-names
      />
      <p class="text-muted-foreground text-sm" i18n>
        A plugin in a plugins block that is not one of Gradle’s own still comes from the Gradle
        Plugin Portal.
      </p>
    }
  `,
})
export class PackageClients {
  public readonly ecosystem = input.required<'npm' | 'maven'>();
  /** The repositories of the ecosystem a client may be pointed at, at least one. */
  public readonly repositories = input.required<readonly ReachableView[]>();
  /** Whom the clients sign in as. */
  public readonly principal = input.required<string>();

  protected readonly npmrcLines = npmrcLines;
  protected readonly yarnrcLines = yarnrcLines;
  protected readonly mavenSettings = mavenSettings;
  protected readonly gradleRepository = gradleRepository;
  protected readonly repositoryOffered = repositoryOffered;

  protected readonly chosen = signal<string | undefined>(undefined);

  protected readonly onlyVirtual = computed(() => {
    const virtual = this.repositories().filter(({ kind }) => kind === 'virtual');
    return virtual.length === 1 ? virtual[0] : undefined;
  });

  protected readonly pointedAt = computed(
    () =>
      this.onlyVirtual() ??
      this.repositories().find(({ repository }) => repository === this.chosen()) ??
      this.repositories()[0],
  );

  protected readonly url = computed(() => this.pointedAt().clientUrl ?? '');
}
