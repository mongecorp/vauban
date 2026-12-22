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
import { Router } from '@angular/router';
import { components } from '@contract';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { Refusal } from '@shared/refusal';
import { EnforcementDialog } from './enforcement-dialog';
import { RepositorySettings } from './repository-settings';
import { StopEnforcementDialog } from './stop-enforcement-dialog';
import { ecosystemSaid } from '@shared/ecosystem';
import { kindSaid } from './words';

type QuotaView = components['schemas']['RepositoryQuotaView'];
type RetentionView = components['schemas']['RepositoryRetentionView'];
type UpstreamStandingView = components['schemas']['UpstreamStandingView'];
type PolicyRuleView = components['schemas']['PolicyRuleView'];

/** The binary units a quota is said in, largest first. */
const UNITS = [
  { symbol: 'TiB', bytes: 1024 ** 4 },
  { symbol: 'GiB', bytes: 1024 ** 3 },
  { symbol: 'MiB', bytes: 1024 ** 2 },
  { symbol: 'KiB', bytes: 1024 },
] as const;
/** The share of its quota a repository holds from which it is warned that pushes will be refused. */
const QUOTA_WARNING_SHARE = 0.9;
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
        <p class="text-muted-foreground" i18n>
          No repository you may read is declared as {{ name() }}.
        </p>
      }
      @if (settings.repository(); as repository) {
        @if (repository.isRetired) {
          <p class="rounded-md border p-3 text-sm" i18n>
            No longer declared: kept as it was, read-only, until its configuration declares it
            again.
          </p>
        }
        <dl class="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-2 text-sm">
          <dt class="text-muted-foreground" i18n>Kind</dt>
          <dd>{{ kindSaid(repository.kind) }}</dd>
          <dt class="text-muted-foreground" i18n>Ecosystem</dt>
          <dd>{{ ecosystemSaid(repository.ecosystem) }}</dd>
          <dt class="text-muted-foreground" i18n>Enforcement</dt>
          <dd class="flex flex-wrap items-center gap-3">
            {{ enforcement() }}
            @if (repository.links.enableEnforcement) {
              <button
                hlmBtn
                variant="outline"
                size="sm"
                type="button"
                (click)="settings.previewEnforcement()"
                i18n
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
                i18n
              >
                Stop enforcing…
              </button>
            }
            @if (repository.enforcementSwitchNeeds === 'set-policy') {
              <p class="text-muted-foreground w-full text-sm">
                @if (repository.isEnforcementEnabled) {
                  <ng-container i18n>
                    Turning enforcement off needs the <strong>set-policy</strong> permission on this
                    repository.
                  </ng-container>
                } @else {
                  <ng-container i18n>
                    Turning enforcement on needs the <strong>set-policy</strong> permission on this
                    repository.
                  </ng-container>
                }
              </p>
            }
          </dd>
          <dt class="text-muted-foreground" i18n>Tags</dt>
          <dd>
            @if (repository.isImmutable) {
              <ng-container i18n>Immutable</ng-container>
            } @else {
              <ng-container i18n>Movable</ng-container>
            }
          </dd>
          <dt class="text-muted-foreground" i18n>Retention</dt>
          <dd>{{ retention() }}</dd>
          <dt class="text-muted-foreground" i18n>Quota</dt>
          <dd>
            @if (isNearQuota()) {
              <span aria-hidden="true">⚠</span>
            }
            {{ quota() }}
          </dd>
          @if (repository.upstream) {
            <dt class="text-muted-foreground" i18n>Upstream</dt>
            <dd class="break-all">{{ repository.upstream }}</dd>
          }
          @if (upstreamStatus(); as status) {
            <dt class="text-muted-foreground" i18n>Upstream status</dt>
            <dd>{{ status }}</dd>
          }
        </dl>
        @if (settings.inheritedRules(); as rules) {
          <section aria-labelledby="inherited-rules" class="flex flex-col gap-2">
            <h2
              id="inherited-rules"
              class="text-muted-foreground text-xs font-semibold uppercase"
              i18n
            >
              Policy rules inherited
            </h2>
            <ul class="text-sm">
              @for (rule of rules; track rule.id) {
                <li>{{ described(rule) }}</li>
              } @empty {
                <li i18n>No policy rule applies: every artefact is served.</li>
              }
            </ul>
          </section>
        }
        @if (repository.kind === 'virtual') {
          <section aria-labelledby="resolution-order" class="flex flex-col gap-2">
            <h2
              id="resolution-order"
              class="text-muted-foreground text-xs font-semibold uppercase"
              i18n
            >
              Resolution order
            </h2>
            <ol class="list-decimal pl-6 text-sm">
              @for (member of repository.resolutionOrder; track member) {
                <li>{{ member }}</li>
              }
            </ol>
            <p class="text-muted-foreground text-sm" i18n>
              Local repositories always resolve before remote ones.
            </p>
          </section>
        }
        <vb-enforcement-dialog
          [repository]="repository.name"
          [impact]="settings.impact()"
          [refusal]="settings.enforcementRefusal()"
          [isAdjustable]="!!repository.links.adjustPolicy"
          (adjusting)="adjustPolicy(repository.name)"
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

  private readonly router = inject(Router);

  /** The repository's name, slashes and all, from the route. */
  readonly name = input.required<string>();
  /** `enforcement` when the person comes back from adjusting the policy to preview it again. */
  readonly preview = input<string>();

  protected readonly enforcement = computed(() => {
    const repository = this.settings.repository();
    if (repository?.isEnforcementDeclared) {
      return repository.isEnforcementEnabled
        ? $localize`Enforced, set by configuration`
        : $localize`Not enforced, set by configuration`;
    }
    return repository?.isEnforcementEnabled ? $localize`Enforced` : $localize`Not enforced`;
  });
  protected readonly retention = computed(() => retentionOf(this.settings.repository()?.retention));
  protected readonly quota = computed(() => quotaOf(this.settings.repository()?.quota));
  protected readonly isNearQuota = computed(() => isNearLimit(this.settings.repository()?.quota));
  protected readonly kindSaid = kindSaid;
  protected readonly ecosystemSaid = ecosystemSaid;
  protected readonly upstreamStatus = computed(() =>
    upstreamStatusOf(this.settings.repository()?.upstreamStanding, this.locale),
  );
  private readonly locale = inject(LOCALE_ID);
  protected readonly described = describedRule;

  constructor() {
    effect(() => void this.open(this.name(), this.preview() === 'enforcement'));
  }

  private async open(name: string, isPreviewing: boolean): Promise<void> {
    await this.settings.load(name);
    if (isPreviewing) {
      await this.settings.previewEnforcement();
    }
  }

  protected adjustPolicy(repository: string): void {
    void this.router.navigate(['/supply/policies'], { queryParams: { for: repository } });
  }
}

function retentionOf(retention: RetentionView | undefined): string {
  const days = retention?.keepDays;
  const last = retention?.keepLast;
  if (days != null && last != null) {
    return $localize`Kept ${days}:days: days, the last ${last}:last: always`;
  }
  if (days != null) {
    return $localize`Kept ${days}:days: days`;
  }
  if (last != null) {
    return $localize`The last ${last}:last: kept`;
  }
  return $localize`Kept until deleted`;
}

function quotaOf(quota: QuotaView | null | undefined): string {
  if (!quota) {
    return $localize`None`;
  }
  const unit = UNITS.find((each) => quota.limitBytes >= each.bytes);
  const used = amountIn(quota.usedBytes, unit);
  const limit = amountIn(quota.limitBytes, unit);
  return isNearLimit(quota)
    ? $localize`${used}:used: of ${limit}:limit: held — pushes are refused at the limit`
    : $localize`${used}:used: of ${limit}:limit: held`;
}

function isNearLimit(quota: QuotaView | null | undefined): boolean {
  return !!quota && quota.usedBytes >= quota.limitBytes * QUOTA_WARNING_SHARE;
}

/** `bytes` in `unit`, the one the limit reads at 1 or above in; in bytes below a kibibyte. */
function amountIn(bytes: number, unit: (typeof UNITS)[number] | undefined): string {
  if (!unit) {
    return $localize`${bytes}:amount: B`;
  }
  return $localize`${(bytes / unit.bytes).toFixed(1)}:amount: ${unit.symbol}:unit:`;
}

function upstreamStatusOf(
  standing: UpstreamStandingView | null | undefined,
  locale: string,
): string | undefined {
  if (!standing) {
    return undefined;
  }
  const since = standing.since
    ? $localize`${formatDate(standing.since, STATUS_SINCE, locale, 'UTC')}:moment: UTC`
    : '';
  switch (standing.kind) {
    case 'reachable':
      return $localize`Reachable since ${since}:since:`;
    case 'servingFromCache':
      return $localize`Unreachable — serving from cache since ${since}:since:`;
    default:
      return $localize`Not asked yet`;
  }
}

/** A rule in one line: its id, its kind, then each setting. */
function describedRule(rule: PolicyRuleView): string {
  const settings = rule.parameters.map((parameter) => `${parameter.name}: ${parameter.value}`);
  return [`${rule.id} — ${rule.kind}`, ...settings].join(', ');
}
