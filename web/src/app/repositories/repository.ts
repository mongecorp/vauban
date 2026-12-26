import {
  afterNextRender,
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  ElementRef,
  inject,
  Injector,
  input,
  viewChild,
} from '@angular/core';
import { Router } from '@angular/router';
import { components } from '@contract';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { Refusal } from '@shared/refusal';
import { TrustedSigners } from './components/trusted-signers';
import { UpstreamStanding } from './components/upstream-standing';
import { EnforcementDialog } from './enforcement-dialog';
import { RepositorySettings } from './repository-settings';
import { RepositoryTrust } from './repository-trust';
import { StopEnforcementDialog } from './stop-enforcement-dialog';
import { ecosystemSaid } from '@shared/ecosystem';
import { SIZE_UNITS, SizeUnit } from '@shared/size';
import { kindSaid } from './words';
import { Page } from '@shared/page';

type QuotaView = components['schemas']['RepositoryQuotaView'];
type RetentionView = components['schemas']['RepositoryRetentionView'];
type PolicyRuleView = components['schemas']['PolicyRuleView'];

/** The share of its quota a repository holds from which it is warned that pushes will be refused. */
const QUOTA_WARNING_SHARE = 0.9;

/** Repository: one repository's settings, read-only. */
@Component({
  selector: 'vb-repository',
  imports: [
    Page,
    EnforcementDialog,
    HlmButtonImports,
    Refusal,
    StopEnforcementDialog,
    TrustedSigners,
    UpstreamStanding,
  ],
  providers: [RepositorySettings, RepositoryTrust],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section vbPage reading class="gap-6">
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
          <p class="rounded-lg border p-3 text-sm" i18n>
            No longer declared: kept as it was, read-only, until its configuration declares it
            again.
          </p>
        }
        <dl class="grid grid-cols-[max-content_1fr] gap-x-8 gap-y-3 rounded-lg border p-5 text-sm">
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
                #switching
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
                #switching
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
          @if (repository.upstreamStanding; as standing) {
            <dt class="text-muted-foreground" i18n>Upstream status</dt>
            <dd><vb-upstream-standing [standing]="standing" /></dd>
          }
        </dl>
        @if (signing.trust() || signing.refusal()) {
          <section aria-labelledby="trusted-signers" class="flex flex-col gap-2 text-sm">
            <h2
              id="trusted-signers"
              class="text-muted-foreground text-xs font-semibold uppercase"
              i18n
            >
              Signers it trusts
            </h2>
            @if (signing.trust(); as trust) {
              <vb-trusted-signers [trust]="trust" />
            } @else if (signing.refusal(); as refusal) {
              <vb-refusal [problem]="refusal" />
            }
          </section>
        }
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
            @if (repository.resolutionOrder.length > 0) {
              <ol class="list-decimal pl-6 text-sm">
                @for (member of repository.resolutionOrder; track member) {
                  <li>{{ member }}</li>
                }
              </ol>
              @if (repository.withheldMembers === 1) {
                <p class="text-muted-foreground text-sm" i18n>
                  1 more member is not named: you may not read it.
                </p>
              } @else if (repository.withheldMembers > 1) {
                <p class="text-muted-foreground text-sm" i18n>
                  {{ repository.withheldMembers }} more members are not named: you may not read
                  them.
                </p>
              }
            } @else if (repository.withheldMembers === 1) {
              <p class="text-muted-foreground text-sm" i18n>
                1 member is not named: you may not read it.
              </p>
            } @else if (repository.withheldMembers > 1) {
              <p class="text-muted-foreground text-sm" i18n>
                {{ repository.withheldMembers }} members are not named: you may not read them.
              </p>
            }
            <p class="text-muted-foreground text-sm" i18n>
              Local repositories always resolve before remote ones.
            </p>
            @if (repository.ecosystem === 'npm') {
              <p class="text-muted-foreground text-sm" i18n>
                Once a local member holds a package, only local members answer for it; a remote
                member is asked only when no local member holds it, so a public package cannot stand
                in for an internal one. Its dist-tags come from the first of those members that has
                them.
              </p>
            }
            @if (repository.ecosystem === 'maven') {
              <p class="text-muted-foreground text-sm" i18n>
                Once a local member holds an artifact, only local members answer for it; a remote
                member is asked only when no local member holds it, so a public artifact cannot
                stand in for an internal one. Its maven-metadata.xml lists the versions of every
                member that answers.
              </p>
            }
          </section>
        }
        <p role="status" class="text-sm" id="enforcement-switched">{{ switchedSaid() }}</p>
        <vb-enforcement-dialog
          [repository]="repository.name"
          [impact]="settings.impact()"
          [refusal]="settings.enforcementRefusal()"
          [isAdjustable]="!!repository.links.adjustPolicy"
          (adjusting)="adjustPolicy(repository.name)"
          (confirmed)="switchTo(settings.enforce())"
          (cancelled)="settings.dismissEnforcement()"
        />
        <vb-stop-enforcement-dialog
          [repository]="repository.name"
          [isAsking]="settings.isStopping()"
          [refusal]="settings.stopRefusal()"
          (confirmed)="switchTo(settings.stopEnforcing())"
          (cancelled)="settings.dismissStopping()"
        />
      }
    </section>
  `,
})
export class Repository {
  protected readonly settings = inject(RepositorySettings);
  protected readonly signing = inject(RepositoryTrust);

  private readonly router = inject(Router);
  private readonly injector = inject(Injector);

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
  /** That the repository now enforces policy, or no longer does; nothing before it is switched. */
  protected readonly switchedSaid = computed(() => {
    const name = this.settings.repository()?.name ?? '';
    switch (this.settings.switched()) {
      case 'enforcing':
        return $localize`:@@enforcement.now:${name}:repository: now enforces policy.`;
      case 'stopped':
        return $localize`:@@enforcement.no-longer:${name}:repository: no longer enforces policy.`;
      default:
        return '';
    }
  });
  /** The button that switches enforcement, focused once a switch takes the other's place. */
  private readonly switching = viewChild<ElementRef<HTMLButtonElement>>('switching');
  protected readonly retention = computed(() => retentionOf(this.settings.repository()?.retention));
  protected readonly quota = computed(() => quotaOf(this.settings.repository()?.quota));
  protected readonly isNearQuota = computed(() => isNearLimit(this.settings.repository()?.quota));
  protected readonly kindSaid = kindSaid;
  protected readonly ecosystemSaid = ecosystemSaid;
  protected readonly described = describedRule;

  constructor() {
    effect(() => void this.open(this.name(), this.preview() === 'enforcement'));
  }

  private async open(name: string, isPreviewing: boolean): Promise<void> {
    await this.settings.load(name);
    if (this.settings.repository()) {
      await this.signing.load(name);
    }
    if (isPreviewing) {
      await this.settings.previewEnforcement();
    }
  }

  /** Waits for a switch of enforcement, then moves focus to the button that took the other's place. */
  protected async switchTo(switching: Promise<void>): Promise<void> {
    await switching;
    if (this.settings.switched()) {
      afterNextRender(() => this.switching()?.nativeElement.focus(), { injector: this.injector });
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
  const unit = SIZE_UNITS.find((each) => quota.limitBytes >= each.bytes);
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
function amountIn(bytes: number, unit: SizeUnit | undefined): string {
  if (!unit) {
    return $localize`${bytes}:amount: B`;
  }
  return $localize`${(bytes / unit.bytes).toFixed(1)}:amount: ${unit.symbol}:unit:`;
}

/** A rule in one line: its id, its kind, then each setting. */
function describedRule(rule: PolicyRuleView): string {
  const settings = rule.parameters.map((parameter) => `${parameter.name}: ${parameter.value}`);
  return [`${rule.id} — ${rule.kind}`, ...settings].join(', ');
}
