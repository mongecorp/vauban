import { formatDate } from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  inject,
  input,
  LOCALE_ID,
} from '@angular/core';
import { components } from '@contract';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { Refusal } from '@shared/refusal';
import { EnforcementDialog } from './enforcement-dialog';
import { RepositorySettings } from './repository-settings';
import { StopEnforcementDialog } from './stop-enforcement-dialog';

type QuotaView = components['schemas']['RepositoryQuotaView'];
type RetentionView = components['schemas']['RepositoryRetentionView'];
type UpstreamStandingView = components['schemas']['UpstreamStandingView'];
type PolicyRuleView = components['schemas']['PolicyRuleView'];

const GIBIBYTE = 1024 ** 3;
const STATUS_SINCE = 'yyyy-MM-dd HH:mm';

/** Repository: one repository's settings, read-only. */
@Component({
  selector: 'vb-repository',
  imports: [EnforcementDialog, HlmButtonImports, Refusal, StopEnforcementDialog],
  providers: [RepositorySettings],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="flex max-w-3xl flex-col gap-6 p-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold break-all">{{ name() }}</h1>
      </header>
      @if (settings.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (settings.isUndeclared()) {
        <p class="text-muted-foreground">No repository you may read is declared as {{ name() }}.</p>
      }
      @if (settings.repository(); as repository) {
        @if (repository.isRetired) {
          <p class="rounded-md border p-3 text-sm">
            No longer declared: kept as it was, read-only, until its configuration declares it
            again.
          </p>
        }
        <dl class="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-2 text-sm">
          <dt class="text-muted-foreground">Kind</dt>
          <dd>{{ repository.kind }}</dd>
          <dt class="text-muted-foreground">Ecosystem</dt>
          <dd>{{ repository.ecosystem }}</dd>
          <dt class="text-muted-foreground">Enforcement</dt>
          <dd class="flex flex-wrap items-center gap-3">
            {{ enforcement() }}
            @if (repository.links.enableEnforcement) {
              <button
                hlmBtn
                variant="outline"
                size="sm"
                type="button"
                (click)="settings.previewEnforcement()"
              >
                Enforce policy…
              </button>
            }
            @if (repository.links.disableEnforcement) {
              <button
                hlmBtn
                variant="outline"
                size="sm"
                type="button"
                (click)="settings.askToStopEnforcing()"
              >
                Stop enforcing…
              </button>
            }
          </dd>
          <dt class="text-muted-foreground">Tags</dt>
          <dd>{{ repository.isImmutable ? 'Immutable' : 'Movable' }}</dd>
          <dt class="text-muted-foreground">Retention</dt>
          <dd>{{ retention() }}</dd>
          <dt class="text-muted-foreground">Quota</dt>
          <dd>{{ quota() }}</dd>
          @if (repository.upstream) {
            <dt class="text-muted-foreground">Upstream</dt>
            <dd class="break-all">{{ repository.upstream }}</dd>
          }
          @if (upstreamStatus(); as status) {
            <dt class="text-muted-foreground">Upstream status</dt>
            <dd>{{ status }}</dd>
          }
        </dl>
        @if (settings.inheritedRules(); as rules) {
          <section aria-labelledby="inherited-rules" class="flex flex-col gap-2">
            <h2 id="inherited-rules" class="text-muted-foreground text-xs font-semibold uppercase">
              Policy rules inherited
            </h2>
            <ul class="text-sm">
              @for (rule of rules; track rule.id) {
                <li>{{ described(rule) }}</li>
              } @empty {
                <li>No policy rule applies: every artefact is served.</li>
              }
            </ul>
          </section>
        }
        @if (repository.kind === 'virtual') {
          <section aria-labelledby="resolution-order" class="flex flex-col gap-2">
            <h2 id="resolution-order" class="text-muted-foreground text-xs font-semibold uppercase">
              Resolution order
            </h2>
            <ol class="list-decimal pl-6 text-sm">
              @for (member of repository.resolutionOrder; track member) {
                <li>{{ member }}</li>
              }
            </ol>
            <p class="text-muted-foreground text-sm">
              Local repositories always resolve before remote ones.
            </p>
          </section>
        }
        <vb-enforcement-dialog
          [repository]="repository.name"
          [impact]="settings.impact()"
          [refusal]="settings.enforcementRefusal()"
          (confirmed)="settings.enforce()"
          (cancelled)="settings.dismissEnforcement()"
        />
        <vb-stop-enforcement-dialog
          [repository]="repository.name"
          [isAsking]="settings.isStopping()"
          [refusal]="settings.stopRefusal()"
          (confirmed)="settings.stopEnforcing()"
          (cancelled)="settings.dismissStopping()"
        />
      }
    </section>
  `,
})
export class Repository {
  protected readonly settings = inject(RepositorySettings);

  /** The repository's name, slashes and all, from the route. */
  readonly name = input.required<string>();

  protected readonly enforcement = computed(() => {
    const repository = this.settings.repository();
    const state = repository?.isEnforcementEnabled ? 'Enforced' : 'Not enforced';
    return repository?.isEnforcementDeclared ? `${state}, set by configuration` : state;
  });
  protected readonly retention = computed(() => retentionOf(this.settings.repository()?.retention));
  protected readonly quota = computed(() => quotaOf(this.settings.repository()?.quota));
  protected readonly upstreamStatus = computed(() =>
    upstreamStatusOf(this.settings.repository()?.upstreamStanding, this.locale),
  );
  private readonly locale = inject(LOCALE_ID);
  protected readonly described = describedRule;

  constructor() {
    effect(() => void this.settings.load(this.name()));
  }
}

function retentionOf(retention: RetentionView | undefined): string {
  const days = retention?.keepDays;
  const last = retention?.keepLast;
  if (days != null && last != null) {
    return `Kept ${days} days, the last ${last} always`;
  }
  if (days != null) {
    return `Kept ${days} days`;
  }
  if (last != null) {
    return `The last ${last} kept`;
  }
  return 'Kept until deleted';
}

function quotaOf(quota: QuotaView | null | undefined): string {
  if (!quota) {
    return 'None';
  }
  return `${gibibytes(quota.usedBytes)} of ${gibibytes(quota.limitBytes)} held`;
}

function gibibytes(bytes: number): string {
  return `${(bytes / GIBIBYTE).toFixed(1)} GiB`;
}

function upstreamStatusOf(
  standing: UpstreamStandingView | null | undefined,
  locale: string,
): string | undefined {
  if (!standing) {
    return undefined;
  }
  const since = standing.since
    ? `${formatDate(standing.since, STATUS_SINCE, locale, 'UTC')} UTC`
    : '';
  switch (standing.kind) {
    case 'reachable':
      return `Reachable since ${since}`;
    case 'servingFromCache':
      return `Unreachable — serving from cache since ${since}`;
    default:
      return 'Not asked yet';
  }
}

/** A rule in one line: its id, its kind, then each setting. */
function describedRule(rule: PolicyRuleView): string {
  const settings = rule.parameters.map((parameter) => `${parameter.name}: ${parameter.value}`);
  return [`${rule.id} — ${rule.kind}`, ...settings].join(', ');
}
