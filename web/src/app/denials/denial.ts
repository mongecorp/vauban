import { ChangeDetectionStrategy, Component, effect, inject, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Refusal } from '@shared/refusal';
import { RefusalFacts } from '@shared/refusal-facts';
import { WaiveForm } from './components/waive-form';
import { DenialPage } from './denial-page';

/** Denial: one refusal, permanent at its reference, and what can be done about it. */
@Component({
  selector: 'vb-denial',
  imports: [Refusal, RefusalFacts, RouterLink, WaiveForm],
  providers: [DenialPage],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="flex max-w-3xl flex-col gap-6 p-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold" i18n>Refused by policy</h1>
        <p class="text-muted-foreground font-mono text-sm break-all">{{ reference() }}</p>
      </header>
      @if (page.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (page.denial(); as denial) {
        @switch (denial.standing?.state) {
          @case ('superseded') {
            @if (denial.standing?.state === 'superseded' && denial.standing.current; as current) {
              <p class="font-medium" i18n>
                Superseded: against
                <a class="underline" [routerLink]="['/supply/advisories', current.advisorySet]"
                  >advisory set {{ current.advisorySet }}</a
                >
                the artefact is now
                {{ current.verdict }}.
              </p>
            }
          }
          @case ('unknown') {
            <p class="font-medium" i18n>No verdict is held for this artefact now.</p>
          }
          @case ('stands') {
            <p class="font-medium" i18n>This refusal still stands.</p>
          }
        }
        <vb-refusal-facts [refusal]="denial" />
        <dl class="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-2 text-sm">
          @if (denial.advisory) {
            <dt class="text-muted-foreground" i18n>Fix</dt>
            <dd>
              @if (denial.fixedVersion) {
                <ng-container i18n>Upgrade to {{ denial.fixedVersion }}</ng-container>
              } @else {
                <ng-container i18n>No fixed version is known yet</ng-container>
              }
            </dd>
          }
          @if (denial.repository) {
            <dt class="text-muted-foreground" i18n>Repository</dt>
            <dd class="break-all">{{ denial.repository }}</dd>
          }
          @if (denial.artefact) {
            <dt class="text-muted-foreground" i18n>Artefact</dt>
            <dd class="font-mono break-all">{{ denial.artefact }}</dd>
          }
        </dl>
        @if (denial.links.waive) {
          <section aria-labelledby="waive" class="flex flex-col gap-3">
            <h2 id="waive" class="text-lg font-semibold" i18n>Waive this finding</h2>
            @if (page.isWaived()) {
              <p role="status" i18n>Waiver granted.</p>
            } @else {
              <vb-waive-form
                [refusal]="page.waiverRefusal()"
                (granted)="page.waive($event.justification, $event.expiresOn)"
              />
            }
          </section>
        }
      }
    </section>
  `,
})
export class Denial {
  protected readonly page = inject(DenialPage);

  /** The denial's reference, from the route. */
  readonly reference = input.required<string>();

  constructor() {
    effect(() => void this.page.load(this.reference()));
  }
}
