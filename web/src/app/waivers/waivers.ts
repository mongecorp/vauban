import {
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  inject,
  OnInit,
  signal,
  viewChild,
  viewChildren,
} from '@angular/core';
import { components } from '@contract';
import { Toasts } from '@core/toasts/toasts';
import { Drawing } from '@shared/drawing';
import { GrantForm } from '@shared/grant-form';
import { Refusal } from '@shared/refusal';
import { FitsTheWindow } from '@shared/dialog-fit';
import { TableImports } from '@shared/table';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { HlmDialogImports } from '@spartan-ng/helm/dialog';
import { HlmTabsImports } from '@spartan-ng/helm/tabs';
import { WaiverRow } from './components/waiver-row';
import { WaiverRegister } from './waiver-register.service';
import { Page } from '@shared/page';

type Affordance = components['schemas']['Affordance'];
type GrantWaiver = components['schemas']['GrantWaiver'];
type WaiverView = components['schemas']['WaiverView'];

/** Waivers: the exceptions in force, those about to expire, and those ended. */
@Component({
  selector: 'vb-waivers',
  imports: [
    Page,
    Drawing,
    GrantForm,
    Refusal,
    WaiverRow,
    FitsTheWindow,
    HlmButtonImports,
    HlmDialogImports,
    HlmTabsImports,
    TableImports,
  ],
  providers: [WaiverRegister],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'flex flex-1 max-[75rem]:flex-col' },
  template: `
    <section vbPage class="min-w-0 flex-1 gap-6">
      <header class="flex flex-wrap items-start justify-between gap-4">
        <div class="flex flex-1 basis-80 flex-col gap-1">
          <h1 #heading tabindex="-1" class="page-title" i18n>Waivers</h1>
          <p class="text-muted-foreground text-sm" i18n>
            The exceptions in force, the next to expire first, and those that have ended.
          </p>
        </div>
        @if (register.register()?.affordances?.grant) {
          <button hlmBtn type="button" (click)="isAsking.set(true)" i18n>Grant a waiver</button>
        }
      </header>
      @if (!register.isKept()) {
        <p class="text-muted-foreground" i18n>This install keeps no waiver register.</p>
      }
      @if (register.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (register.register(); as kept) {
        @if (!kept.affordances.grant) {
          <p class="text-muted-foreground text-sm" i18n>You may grant a waiver in no repository.</p>
        }
        <hlm-tabs [tab]="'current'" class="gap-4">
          <hlm-tabs-list aria-label="Waivers by standing" i18n-aria-label>
            <button [hlmTabsTrigger]="'current'" i18n>
              In force ({{ register.current().length }})
            </button>
            <button [hlmTabsTrigger]="'ended'" i18n>Ended ({{ register.ended().length }})</button>
          </hlm-tabs-list>
          <div [hlmTabsContent]="'current'">
            <div
              class="relative overflow-x-auto"
              role="region"
              [attr.aria-label]="'Waivers in force'"
              tabindex="0"
            >
              <table vbTable class="min-w-208">
                <thead vbTableHead>
                  <tr>
                    <th vbHeaderCell scope="col" class="w-44" i18n>Advisory</th>
                    <th vbHeaderCell scope="col" i18n>What it waives, and why</th>
                    <th vbHeaderCell scope="col" class="w-36" i18n>Repository</th>
                    <th vbHeaderCell scope="col" class="w-32" i18n>Expires</th>
                    <th vbHeaderCell scope="col" class="w-28">
                      <span class="sr-only" i18n>Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody vbTableBody>
                  @for (waiver of register.current(); track waiver.id) {
                    <tr vbWaiverRow [waiver]="waiver" [revoking]="revoke"></tr>
                  } @empty {
                    <tr>
                      <td vbCell colspan="5" class="text-muted-foreground" i18n>
                        No waiver is in force.
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          </div>
          <div [hlmTabsContent]="'ended'">
            <div
              class="relative overflow-x-auto"
              role="region"
              [attr.aria-label]="'Waivers ended'"
              tabindex="0"
            >
              <table vbTable class="min-w-208">
                <thead vbTableHead>
                  <tr>
                    <th vbHeaderCell scope="col" class="w-44" i18n>Advisory</th>
                    <th vbHeaderCell scope="col" i18n>What it waives, and why</th>
                    <th vbHeaderCell scope="col" class="w-36" i18n>Repository</th>
                    <th vbHeaderCell scope="col" class="w-32" i18n>Ended</th>
                    <th vbHeaderCell scope="col" class="w-28">
                      <span class="sr-only" i18n>Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody vbTableBody>
                  @for (waiver of register.ended(); track waiver.id) {
                    <tr vbWaiverRow [waiver]="waiver" [revoking]="revoke"></tr>
                  } @empty {
                    <tr>
                      <td vbCell colspan="5" class="text-muted-foreground" i18n>
                        No waiver has ended.
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          </div>
        </hlm-tabs>
        @if (kept.affordances.grant && kept.affordances.consequence) {
          <hlm-dialog [state]="isAsking() ? 'open' : 'closed'" (closed)="leave()">
            <ng-template hlmDialogPortal>
              <hlm-dialog-content vbFitsTheWindow class="sm:max-w-xl">
                <hlm-dialog-header>
                  <h2 hlmDialogTitle i18n>Grant a waiver</h2>
                </hlm-dialog-header>
                <vb-grant-form
                  [grantable]="kept.grantable"
                  [latestExpiry]="kept.affordances.grant.latestExpiry"
                  [consequence]="register.consequence()"
                  [refusal]="register.grantRefusal()"
                  [isReviewing]="register.isReviewing()"
                  [isGranting]="register.isGranting()"
                  (consider)="register.consider(kept.affordances.consequence, $event)"
                  (grant)="grant(kept.affordances.grant, $event)"
                  (edited)="register.change()"
                />
              </hlm-dialog-content>
            </ng-template>
          </hlm-dialog>
        }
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
  private readonly toasts = inject(Toasts);
  private readonly rows = viewChildren(WaiverRow);
  private readonly heading = viewChild<ElementRef<HTMLElement>>('heading');
  protected readonly isAsking = signal(false);

  ngOnInit(): Promise<void> {
    return this.register.load();
  }

  /** Closes the form, and forgets what it was reviewing. */
  protected leave(): void {
    this.isAsking.set(false);
    this.register.change();
  }

  /** Grants the waiver, then closes the form it was asked in. */
  protected async grant(offered: Affordance, waiver: GrantWaiver): Promise<void> {
    if (await this.register.grant(offered, waiver)) {
      this.leave();
      this.toasts.done($localize`:@@waiver.granted:Waiver granted.`, () =>
        this.heading()?.nativeElement.focus(),
      );
    }
  }

  /** Revokes `waiver`, moves focus to the next one's Revoke in its section, then says so. */
  protected readonly revoke = async (waiver: WaiverView): Promise<void> => {
    const place = this.register.current().indexOf(waiver);
    const { advisory } = waiver;
    this.toasts.settle(
      await this.register.revoke(waiver),
      {
        done: $localize`:@@waiver.revoked:The waiver of ${advisory}:advisory: is revoked.`,
        refused: $localize`:@@waiver.not-revoked:Could not revoke the waiver of ${advisory}:advisory:.`,
      },
      () => {
        const next = this.register.current().at(place);
        const row = this.rows().find((row) => row.waiver() === next && next?.revoke);
        (row ?? this.heading()?.nativeElement)?.focus();
      },
    );
  };
}
