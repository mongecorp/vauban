import {
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  inject,
  OnInit,
  viewChild,
} from '@angular/core';
import { components } from '@contract';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { lucideClock } from '@ng-icons/lucide';
import { GrantForm } from '@shared/grant-form';
import { Refusal } from '@shared/refusal';
import { WaiverRow } from './components/waiver-row';
import { WaiverRegister } from './waiver-register.service';

type Affordance = components['schemas']['Affordance'];
type GrantWaiver = components['schemas']['GrantWaiver'];

/** Waivers: the exceptions in force, those about to expire, and those ended. */
@Component({
  selector: 'vb-waivers',
  imports: [GrantForm, NgIcon, Refusal, WaiverRow],
  providers: [WaiverRegister, provideIcons({ lucideClock })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="flex max-w-3xl flex-col gap-8 p-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold" i18n>Waivers</h1>
        <p class="text-muted-foreground" i18n>
          The exceptions in force, those about to expire, and those that have ended.
        </p>
      </header>
      @if (!register.isKept()) {
        <p class="text-muted-foreground" i18n>This install keeps no waiver register.</p>
      }
      @if (register.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (register.register(); as kept) {
        <section aria-labelledby="expiring" class="flex flex-col gap-3">
          <h2 id="expiring" class="flex items-center gap-2 text-lg font-semibold" i18n>
            <ng-icon name="lucideClock" aria-hidden="true" />
            Expiring within 7 days
          </h2>
          <ul class="divide-y rounded-md border">
            @for (waiver of register.expiring(); track waiver.id) {
              <li><vb-waiver-row [waiver]="waiver" /></li>
            } @empty {
              <li class="text-muted-foreground p-3 text-sm" i18n>None expires within 7 days.</li>
            }
          </ul>
        </section>
        <section aria-labelledby="in-force" class="flex flex-col gap-3">
          <h2 id="in-force" class="text-lg font-semibold" i18n>In force</h2>
          <ul class="divide-y rounded-md border">
            @for (waiver of register.inForce(); track waiver.id) {
              <li><vb-waiver-row [waiver]="waiver" /></li>
            } @empty {
              <li class="text-muted-foreground p-3 text-sm" i18n>No other waiver is in force.</li>
            }
          </ul>
        </section>
        <section aria-labelledby="grant" class="flex flex-col gap-3">
          <h2 #grantHeading id="grant" tabindex="-1" class="text-lg font-semibold" i18n>
            Grant a waiver
          </h2>
          <p role="status" class="text-sm" [class.sr-only]="!register.isGranted()">
            @if (register.isGranted()) {
              <ng-container i18n>Waiver granted.</ng-container>
            }
          </p>
          @if (kept.affordances.grant && kept.affordances.consequence) {
            <vb-grant-form
              [grantable]="kept.grantable"
              [latestExpiry]="kept.affordances.grant.latestExpiry"
              [consequence]="register.consequence()"
              [refusal]="register.grantRefusal()"
              [isReviewing]="register.isReviewing()"
              [isGranting]="register.isGranting()"
              (consider)="register.consider(kept.affordances.consequence, $event)"
              (grant)="grant(kept.affordances.grant, $event)"
              (change)="register.change()"
            />
          } @else {
            <p class="text-muted-foreground text-sm" i18n>
              You may grant a waiver in no repository.
            </p>
          }
        </section>
        <section aria-labelledby="ended" class="flex flex-col gap-3">
          <h2 id="ended" class="text-lg font-semibold" i18n>Ended</h2>
          <ul class="divide-y rounded-md border">
            @for (waiver of register.ended(); track waiver.id) {
              <li><vb-waiver-row [waiver]="waiver" /></li>
            } @empty {
              <li class="text-muted-foreground p-3 text-sm" i18n>No waiver has ended.</li>
            }
          </ul>
        </section>
      }
    </section>
  `,
})
export class Waivers implements OnInit {
  protected readonly register = inject(WaiverRegister);
  private readonly grantHeading = viewChild<ElementRef<HTMLElement>>('grantHeading');

  ngOnInit(): Promise<void> {
    return this.register.load();
  }

  /** Grants the waiver, then moves focus off the button it leaves with to the section's heading. */
  protected async grant(offered: Affordance, waiver: GrantWaiver): Promise<void> {
    await this.register.grant(offered, waiver);
    if (this.register.isGranted()) {
      this.grantHeading()?.nativeElement.focus();
    }
  }
}
