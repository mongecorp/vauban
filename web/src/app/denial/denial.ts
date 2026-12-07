import { Clipboard } from '@angular/cdk/clipboard';
import { ChangeDetectionStrategy, Component, inject, input, OnInit } from '@angular/core';
import { Router } from '@angular/router';
import { components } from '@contract';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { DenialReading } from './denial-reading.service';

type DenialView = components['schemas']['DenialView'];
type DenialStandingView = components['schemas']['DenialStandingView'];
type WaiveAffordance = components['schemas']['WaiveAffordance'];

/** Denial: one refusal explained completely, in the order of what to do next. */
@Component({
  selector: 'vb-denial',
  imports: [HlmButtonImports],
  providers: [DenialReading],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="flex max-w-3xl flex-col gap-8 p-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold">Refused</h1>
        <p class="text-muted-foreground font-mono text-sm break-all">{{ reference() }}</p>
      </header>
      @if (reading.problem(); as problem) {
        <p role="status" class="rounded-md border p-3 text-sm">{{ problem.detail }}</p>
      }
      @if (reading.denial(); as denial) {
        @if (standing(denial.standing); as said) {
          <p role="status" class="rounded-md border p-3 text-sm">{{ said }}</p>
        }
        @if (denial.component) {
          <section aria-labelledby="remedy" class="flex flex-col gap-2 rounded-md border p-4">
            <h2 id="remedy" class="text-muted-foreground text-xs font-semibold uppercase">
              What you can do
            </h2>
            @if (denial.fixedVersion) {
              <p class="font-medium break-all">
                Upgrade {{ denial.component }} to {{ denial.fixedVersion }}
              </p>
              <p class="text-sm">Fixes {{ denial.advisory }} and clears this refusal.</p>
            } @else {
              <p class="font-medium break-all">
                No fixed version of {{ denial.component }} exists yet.
              </p>
            }
            @if (denial.path) {
              <p class="text-muted-foreground text-sm break-all">Found at {{ denial.path }}</p>
            }
          </section>
        }
        <section aria-labelledby="why" class="flex flex-col gap-2">
          <h2 id="why" class="text-muted-foreground text-xs font-semibold uppercase">Why</h2>
          <dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            <dt class="text-muted-foreground">Rule</dt>
            <dd class="font-mono">{{ denial.rule }}</dd>
            @if (denial.advisory) {
              <dt class="text-muted-foreground">Finding</dt>
              <dd>{{ denial.advisory }}{{ denial.severity ? ' · ' + denial.severity : '' }}</dd>
            }
            @if (denial.component) {
              <dt class="text-muted-foreground">In</dt>
              <dd class="break-all">{{ denial.component }}</dd>
            }
            @if (denial.artefact) {
              <dt class="text-muted-foreground">Artefact</dt>
              <dd class="font-mono break-all">{{ denial.artefact }}</dd>
            }
            @if (denial.repository) {
              <dt class="text-muted-foreground">Repository</dt>
              <dd>{{ denial.repository }}</dd>
            }
          </dl>
          @if (denial.advisorySet) {
            <p class="text-muted-foreground text-sm">
              Evaluated against advisory set {{ denial.advisorySet }}
            </p>
          }
        </section>
        <section aria-labelledby="author" class="flex flex-col gap-1">
          <h2 id="author" class="text-muted-foreground text-xs font-semibold uppercase">
            Who set this rule
          </h2>
          <p class="text-sm">
            {{ denial.ruleAuthor }} · last modified {{ denial.ruleModifiedAt.slice(0, 10) }}
          </p>
        </section>
        @if (denial.advisory && denial.component) {
          <section aria-labelledby="waiver" class="flex flex-col gap-2">
            <h2 id="waiver" class="text-muted-foreground text-xs font-semibold uppercase">
              If you cannot upgrade
            </h2>
            @if (denial.links.waive; as waive) {
              <div>
                <button hlmBtn variant="outline" type="button" (click)="grant(waive)">
                  Grant a waiver of this finding
                </button>
              </div>
            } @else {
              @if (denial.repository) {
                <p class="text-sm">
                  A waiver may be granted by anyone holding waive on {{ denial.repository }}.
                </p>
              }
              <div>
                <button hlmBtn variant="outline" type="button" (click)="copySummary(denial)">
                  Copy summary to send
                </button>
              </div>
            }
          </section>
        }
      }
    </section>
  `,
})
export class Denial implements OnInit {
  private readonly clipboard = inject(Clipboard);
  private readonly router = inject(Router);
  protected readonly reading = inject(DenialReading);

  public readonly reference = input.required<string>();

  ngOnInit(): Promise<void> {
    return this.reading.load(this.reference());
  }

  protected standing(standing: DenialStandingView | null | undefined): string | undefined {
    const judgedUnder = this.reading.denial()?.advisorySet;
    switch (standing?.state) {
      case 'superseded':
        return (
          `This refusal stood under advisory set ${judgedUnder}. ` +
          `The artefact is now ${standing.current.verdict}, ` +
          `under advisory set ${standing.current.advisorySet}.`
        );
      case 'unknown':
        return (
          'Whether this refusal still stands is not known: ' +
          'the artefact has not been judged again since its inputs changed.'
        );
      default:
        return undefined;
    }
  }

  protected grant(waive: WaiveAffordance) {
    void this.router.navigateByUrl('/supply/waivers', { state: { prefill: waive.prefill } });
  }

  protected copySummary(denial: DenialView) {
    this.clipboard.copy(
      `Refusal ${denial.reference}: rule \`${denial.rule}\` refused ` +
        `${denial.advisory} in ${denial.component}` +
        (denial.repository ? ` in ${denial.repository}` : '') +
        `. ${location.href}`,
    );
  }
}
