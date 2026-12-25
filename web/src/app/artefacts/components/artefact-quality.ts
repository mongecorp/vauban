import { DecimalPipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { components } from '@contract';
import { NgIcon, provideIcons } from '@ng-icons/core';
import {
  lucideCircleCheck,
  lucideCircleMinus,
  lucideClock,
  lucidePaperclip,
} from '@ng-icons/lucide';

type ArtefactCompositionView = components['schemas']['ArtefactCompositionView'];

/** How completely its composition was read, as one fact, and what that means when not whole. */
@Component({
  selector: 'vb-artefact-quality',
  imports: [DecimalPipe, NgIcon],
  providers: [provideIcons({ lucideCircleCheck, lucideCircleMinus, lucideClock, lucidePaperclip })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let view = composition();
    @let count = view.components.length;
    <ul aria-label="Composition" i18n-aria-label class="text-sm">
      <li class="flex items-center gap-2">
        @switch (stated()) {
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
          @case ('supplied') {
            <ng-icon name="lucidePaperclip" aria-hidden="true" />
            <span i18n>Composition supplied as a signed SBOM</span>
          }
          @case ('not-read') {
            <ng-icon name="lucideCircleMinus" aria-hidden="true" />
            <span i18n>Vauban does not read what is inside this kind of artefact.</span>
          }
          @case ('given-up') {
            <span class="font-bold" aria-hidden="true">⚠</span>
            <span i18n>Reading its composition failed. Nothing will be read again by itself.</span>
          }
          @case ('per-image') {
            <ng-icon name="lucideCircleMinus" aria-hidden="true" />
            <span i18n>Each image it lists has its own composition.</span>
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
  /** Whether a signed SBOM was supplied for it. */
  public readonly isSupplied = input.required<boolean>();

  /** Its quality, or that it was supplied where nothing will be read. */
  protected readonly stated = computed(() => {
    const { quality } = this.composition();
    return this.isSupplied() && ['not-read', 'given-up'].includes(quality) ? 'supplied' : quality;
  });
}
