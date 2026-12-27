import {
  afterNextRender,
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  inject,
  Injector,
  OnInit,
  signal,
  viewChild,
  viewChildren,
} from '@angular/core';
import { components } from '@contract';
import { Drawing } from '@shared/drawing';
import { GrantForm } from '@shared/grant-form';
import { Refusal } from '@shared/refusal';
import { Sign } from '@shared/sign';
import { WaiverRow } from './components/waiver-row';
import { WaiverRegister } from './waiver-register.service';
import { Page } from '@shared/page';

type Affordance = components['schemas']['Affordance'];
type GrantWaiver = components['schemas']['GrantWaiver'];
type Problem = components['schemas']['Problem'];
type WaiverView = components['schemas']['WaiverView'];

/** Waivers: the exceptions in force, those about to expire, and those ended. */
@Component({
  selector: 'vb-waivers',
  imports: [Page, Drawing, GrantForm, Refusal, Sign, WaiverRow],
  providers: [WaiverRegister],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'flex flex-1 max-[75rem]:flex-col' },
  template: `
    <section vbPage class="min-w-0 flex-1 gap-8">
      <header class="flex flex-col gap-1">
        <h1 class="page-title" i18n>Waivers</h1>
        <p class="text-muted-foreground text-sm" i18n>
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
        <p role="status" id="waiver-revoked" class="text-sm" [class.sr-only]="!revoked()">
          {{ revoked() }}
        </p>
        <section aria-labelledby="expiring" class="flex flex-col gap-3">
          <h2
            #expiringHeading
            id="expiring"
            tabindex="-1"
            class="flex items-center gap-2 section-title"
            i18n
          >
            @if (register.expiring().length > 0) {
              <vb-sign name="signAttention" />
            }
            Expiring within 7 days
          </h2>
          <ul class="ruled divide-y border-b">
            @for (waiver of register.expiring(); track waiver.id) {
              <li><vb-waiver-row [waiver]="waiver" [revoking]="revoke" /></li>
            } @empty {
              <li class="text-muted-foreground py-4 text-sm" i18n>None expires within 7 days.</li>
            }
          </ul>
        </section>
        <section aria-labelledby="in-force" class="flex flex-col gap-3">
          <h2 #inForceHeading id="in-force" tabindex="-1" class="section-title" i18n>In force</h2>
          <ul class="ruled divide-y border-b">
            @for (waiver of register.inForce(); track waiver.id) {
              <li><vb-waiver-row [waiver]="waiver" [revoking]="revoke" /></li>
            } @empty {
              <li class="text-muted-foreground py-4 text-sm" i18n>No other waiver is in force.</li>
            }
          </ul>
        </section>
        <section aria-labelledby="grant" class="flex flex-col gap-3">
          <h2 #grantHeading id="grant" tabindex="-1" class="section-title" i18n>Grant a waiver</h2>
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
          <h2 id="ended" class="section-title" i18n>Ended</h2>
          <ul class="ruled divide-y border-b">
            @for (waiver of register.ended(); track waiver.id) {
              <li><vb-waiver-row [waiver]="waiver" [revoking]="revoke" /></li>
            } @empty {
              <li class="text-muted-foreground py-4 text-sm" i18n>No waiver has ended.</li>
            }
          </ul>
        </section>
      }
    </section>
    @if (register.isEmpty()) {
      <vb-drawing
        name="pass"
        class="mx-auto mt-16 mb-8 w-4/5 max-w-150 min-[75rem]:mr-10 min-[75rem]:w-2/5"
      />
    }
  `,
})
export class Waivers implements OnInit {
  protected readonly register = inject(WaiverRegister);
  /** That the last waiver revoked here is, in words. */
  protected readonly revoked = signal('');
  private readonly injector = inject(Injector);
  private readonly rows = viewChildren(WaiverRow);
  private readonly expiringHeading = viewChild<ElementRef<HTMLElement>>('expiringHeading');
  private readonly inForceHeading = viewChild<ElementRef<HTMLElement>>('inForceHeading');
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

  /** Revokes `waiver`, moves focus to the next one's Revoke in its section, then says it is revoked. */
  protected readonly revoke = async (waiver: WaiverView): Promise<Problem | undefined> => {
    const isExpiring = waiver.standing === 'expiring';
    const section = isExpiring ? this.register.expiring : this.register.inForce;
    const heading = isExpiring ? this.expiringHeading : this.inForceHeading;
    const place = section().indexOf(waiver);
    this.revoked.set('');
    const refusal = await this.register.revoke(waiver);
    if (!refusal) {
      afterNextRender(
        () => {
          const next = section().at(place);
          const row = this.rows().find((row) => row.waiver() === next && next?.revoke);
          (row ?? heading()?.nativeElement)?.focus();
          this.revoked.set($localize`The waiver of ${waiver.advisory}:advisory: is revoked.`);
        },
        { injector: this.injector },
      );
    }
    return refusal;
  };
}
