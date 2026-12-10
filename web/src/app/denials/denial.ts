import { DatePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, effect, inject, input } from '@angular/core';
import { Refusal } from '@shared/refusal';
import { WaiveForm } from './components/waive-form';
import { DenialPage } from './denial-page';

/** Denial: one refusal, permanent at its reference, and what can be done about it. */
@Component({
  selector: 'vb-denial',
  imports: [DatePipe, Refusal, WaiveForm],
  providers: [DenialPage],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="flex max-w-3xl flex-col gap-6 p-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold">Refused by policy</h1>
        <p class="text-muted-foreground font-mono text-sm break-all">{{ reference() }}</p>
      </header>
      @if (page.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (page.denial(); as denial) {
        @switch (denial.standing?.state) {
          @case ('superseded') {
            @if (denial.standing?.state === 'superseded' && denial.standing.current; as current) {
              <p class="font-medium">
                Superseded: against advisory set {{ current.advisorySet }} the artefact is now
                {{ current.verdict }}.
              </p>
            }
          }
          @case ('unknown') {
            <p class="font-medium">No verdict is held for this artefact now.</p>
          }
          @case ('stands') {
            <p class="font-medium">This refusal still stands.</p>
          }
        }
        <dl class="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-2 text-sm">
          <dt class="text-muted-foreground">Rule</dt>
          <dd>
            {{ denial.rule }}, set by {{ denial.ruleAuthor }} on
            {{ denial.ruleModifiedAt | date: 'yyyy-MM-dd HH:mm' : 'UTC' }} UTC
          </dd>
          @if (denial.advisory) {
            <dt class="text-muted-foreground">Advisory</dt>
            <dd>{{ denial.advisory }}{{ denial.severity ? ' (' + denial.severity + ')' : '' }}</dd>
          }
          @if (denial.component) {
            <dt class="text-muted-foreground">Component</dt>
            <dd class="break-all">{{ denial.component }}</dd>
          }
          @if (denial.path) {
            <dt class="text-muted-foreground">Found at</dt>
            <dd class="break-all">{{ denial.path }}</dd>
          }
          @if (denial.advisory) {
            <dt class="text-muted-foreground">Fix</dt>
            <dd>
              {{
                denial.fixedVersion
                  ? 'Upgrade to ' + denial.fixedVersion
                  : 'No fixed version is known yet'
              }}
            </dd>
          }
          @if (denial.repository) {
            <dt class="text-muted-foreground">Repository</dt>
            <dd class="break-all">{{ denial.repository }}</dd>
          }
          @if (denial.artefact) {
            <dt class="text-muted-foreground">Artefact</dt>
            <dd class="font-mono break-all">{{ denial.artefact }}</dd>
          }
        </dl>
        @if (denial.links.waive) {
          <section aria-labelledby="waive" class="flex flex-col gap-3">
            <h2 id="waive" class="text-lg font-semibold">Waive this finding</h2>
            @if (page.isWaived()) {
              <p role="status">Waiver granted.</p>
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
