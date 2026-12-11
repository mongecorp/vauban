import { DecimalPipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { components } from '@contract';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { lucideCircleCheck, lucideClock } from '@ng-icons/lucide';

type ArtefactCompositionView = components['schemas']['ArtefactCompositionView'];

/** How completely its composition was read, as one fact, and what that means when not whole. */
@Component({
  selector: 'vb-artefact-quality',
  imports: [DecimalPipe, NgIcon],
  providers: [provideIcons({ lucideCircleCheck, lucideClock })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let view = composition();
    @let count = view.components.length;
    <ul aria-label="Composition" i18n-aria-label class="text-sm">
      <li class="flex items-center gap-2">
        @switch (view.quality) {
          @case ('complete') {
            <ng-icon name="lucideCircleCheck" aria-hidden="true" />
            <span i18n
              >Composition complete ·
              {count, plural, =1 {1 component} other {{{ count | number }} components}}</span
            >
          }
          @case ('partial') {
            <span class="font-bold" aria-hidden="true">⚠</span>
            <span i18n
              >Composition partial ·
              {count, plural,
                =1 {1 component read}
                other {{{ count | number }} components read}
              }</span
            >
          }
          @case ('unknown') {
            <span class="font-bold" aria-hidden="true">⚠</span>
            <span i18n>Composition unknown</span>
          }
          @default {
            <ng-icon name="lucideClock" aria-hidden="true" />
            <span i18n>Composition not recorded yet</span>
          }
        }
      </li>
    </ul>
    @switch (view.quality) {
      @case ('unknown') {
        <div class="bg-muted mt-3 rounded-md p-3 text-sm">
          <p><strong i18n>Its composition is unknown:</strong> {{ view.unknown?.explanation }}</p>
        </div>
      }
      @case ('partial') {
        <div class="bg-muted mt-3 flex flex-col gap-1 rounded-md p-3 text-sm">
          <p>
            <strong i18n>Its composition was only partly read.</strong>
            <ng-container i18n>
              Findings below are from what could be parsed; absence is not evidence.</ng-container
            >
          </p>
          <p i18n>These records could not be read:</p>
          <ul class="list-disc pl-5">
            @for (unread of view.partial ?? []; track unread.path) {
              <li>
                <span class="font-mono text-xs">{{ unread.path }}</span>: {{ unread.detail }}
              </li>
            }
          </ul>
        </div>
      }
    }
  `,
})
export class ArtefactQuality {
  public readonly composition = input.required<ArtefactCompositionView>();
}
