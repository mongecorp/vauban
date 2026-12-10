import { ChangeDetectionStrategy, Component, effect, inject, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Refusal } from '@shared/refusal';
import { HlmButtonImports } from '@spartan-ng/helm/button';
import { AffectedAnswer, causeSaid } from './affected-answer';

/** Find affected: what an advisory affects across every held artefact. */
@Component({
  selector: 'vb-affected',
  imports: [HlmButtonImports, Refusal, RouterLink],
  providers: [AffectedAnswer],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="flex max-w-4xl flex-col gap-6 p-6">
      <header class="flex flex-col gap-1">
        <h1 class="text-2xl font-semibold">What {{ id() }} affects</h1>
        <p class="text-muted-foreground">
          Every held artefact, released first. An artefact whose composition is not known complete
          is undetermined, never unaffected.
        </p>
      </header>
      @if (page.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (page.answer(); as answer) {
        @if (answer.advisories.length === 0) {
          <p>No feed knows {{ id() }}.</p>
        } @else {
          <section aria-labelledby="records" class="flex flex-col gap-2">
            <h2 id="records" class="text-lg font-semibold">Records</h2>
            <ul class="flex flex-col divide-y rounded-md border">
              @for (advisory of answer.advisories; track advisory.feed + advisory.id) {
                <li class="flex flex-wrap gap-2 p-3 text-sm">
                  <span class="font-medium">{{ advisory.id }}</span>
                  <span class="text-muted-foreground">{{ advisory.feed }}</span>
                  @if (advisory.isWithdrawn) {
                    <span>withdrawn by its feed</span>
                  }
                </li>
              }
            </ul>
          </section>
          <section aria-labelledby="affected" class="flex flex-col gap-2">
            <h2 id="affected" class="text-lg font-semibold">
              Affected: {{ answer.affected.count }}
            </h2>
            @if (page.affected().length > 0) {
              <ul class="flex flex-col divide-y rounded-md border">
                @for (artefact of page.affected(); track artefact.digest) {
                  <li class="flex flex-wrap items-center gap-2 p-3 text-sm">
                    <span class="font-medium">{{ artefact.repositories.join(', ') }}</span>
                    @if (artefact.isReleased) {
                      <span>Released</span>
                    }
                    <a
                      class="font-mono text-xs underline underline-offset-4"
                      [title]="artefact.digest"
                      [routerLink]="'/supply/artefacts/' + artefact.digest"
                      >{{ short(artefact.digest) }}</a
                    >
                    <span class="text-muted-foreground">
                      @for (found of artefact.advisories; track found.feed + found.id) {
                        {{ found.id }}
                      }
                    </span>
                  </li>
                }
              </ul>
            }
            @if (page.moreAffected()) {
              <div>
                <button hlmBtn variant="outline" type="button" (click)="page.showMoreAffected()">
                  Show more affected
                </button>
              </div>
            }
          </section>
          <section aria-labelledby="undetermined" class="flex flex-col gap-2">
            <h2 id="undetermined" class="text-lg font-semibold">
              Undetermined: {{ answer.undetermined.count }}
            </h2>
            @if (answer.undetermined.causes.length > 0) {
              <ul class="flex flex-col gap-1 text-sm">
                @for (counted of answer.undetermined.causes; track counted.cause) {
                  <li>{{ cause(counted.cause) }}: {{ counted.count }}</li>
                }
              </ul>
            }
            @if (page.undetermined().length > 0) {
              <ul class="flex flex-col divide-y rounded-md border">
                @for (artefact of page.undetermined(); track artefact.digest) {
                  <li class="flex flex-wrap items-center gap-2 p-3 text-sm">
                    <span class="font-medium">{{ artefact.repositories.join(', ') }}</span>
                    @if (artefact.isReleased) {
                      <span>Released</span>
                    }
                    <a
                      class="font-mono text-xs underline underline-offset-4"
                      [title]="artefact.digest"
                      [routerLink]="'/supply/artefacts/' + artefact.digest"
                      >{{ short(artefact.digest) }}</a
                    >
                    <span class="text-muted-foreground">{{ cause(artefact.cause) }}</span>
                  </li>
                }
              </ul>
            }
            @if (page.moreUndetermined()) {
              <div>
                <button
                  hlmBtn
                  variant="outline"
                  type="button"
                  (click)="page.showMoreUndetermined()"
                >
                  Show more undetermined
                </button>
              </div>
            }
          </section>
          <section aria-labelledby="unaffected" class="flex flex-col gap-2">
            <h2 id="unaffected" class="text-lg font-semibold">
              Unaffected: {{ answer.unaffected.count }}
            </h2>
            <p class="text-muted-foreground text-sm">
              Held, of complete composition, and not found affected.
            </p>
          </section>
        }
      }
    </section>
  `,
})
export class Affected {
  protected readonly page = inject(AffectedAnswer);

  public readonly id = input.required<string>();

  constructor() {
    effect(() => void this.page.load(this.id()));
  }

  protected short(digest: string): string {
    return digest.slice(0, 'sha256:'.length + 12);
  }

  protected cause(cause: string): string {
    return causeSaid(cause);
  }
}
