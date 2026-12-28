import { ChangeDetectionStrategy, Component, inject, OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Refusal } from '@shared/refusal';
import { Sign } from '@shared/sign';
import { Snippet } from '@shared/snippet';
import { Works } from '@shared/works';
import { HlmSkeletonImports } from '@spartan-ng/helm/skeleton';
import { Step } from './step';
import { InstallProgress } from './install-progress';
import { Page } from '@shared/page';

/** Get started: five steps from a fresh install, each ticked by the install's state. */
@Component({
  selector: 'vb-get-started',
  imports: [Page, HlmSkeletonImports, RouterLink, Refusal, Sign, Snippet, Step, Works],
  providers: [InstallProgress],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { class: 'flex flex-1' },
  template: `
    <section vbPage class="min-w-0 flex-1 gap-6">
      <header class="flex flex-col gap-1">
        <div class="flex flex-wrap items-baseline justify-between gap-2">
          <h1 class="page-title" i18n>Get started</h1>
          @if (progress.steps()) {
            <p class="text-muted-foreground text-sm">
              <span i18n>{{ progress.done() }} of {{ progress.of() }}</span>
            </p>
          }
        </div>
        @if (progress.steps()) {
          <p class="text-muted-foreground" i18n>
            This checklist is a view of real state. Doing any step from a terminal ticks it here.
          </p>
        }
      </header>
      @if (progress.isNothingToSetUp()) {
        <p class="text-muted-foreground" i18n>There is nothing for you to set up.</p>
      }
      @if (progress.isReading()) {
        <div class="ruled flex flex-col gap-5 border-b pb-4 *:first:mt-4" aria-hidden="true">
          @for (width of placeholders; track $index) {
            <hlm-skeleton class="h-5" [class]="width" />
          }
        </div>
      }
      @if (progress.refusal(); as refusal) {
        <vb-refusal [problem]="refusal" />
      }
      @if (progress.steps(); as steps) {
        <ol class="ruled divide-y border-b">
          <li
            vbStep
            [position]="1"
            heading="Create a repository"
            i18n-heading
            [isDone]="steps.isRepositoryCreated"
          >
            <p class="text-sm" i18n>
              Declare one in the chart's <code>registry.repositories</code> value, then upgrade the
              release:
            </p>
            <vb-snippet
              [text]="progress.declaration()"
              names="the repository declaration"
              i18n-names
            />
          </li>
          <li
            vbStep
            [position]="2"
            heading="Push an artefact"
            i18n-heading
            [isDone]="steps.isArtefactPushed"
          >
            <p class="text-sm" i18n>Log in with a token, then push an image you already build:</p>
            <vb-snippet [text]="progress.login()" names="the docker login command" i18n-names />
            <vb-snippet [text]="progress.push()" names="the docker push command" i18n-names />
            @if (progress.canGetAToken()) {
              <p class="text-sm" i18n>
                No token yet?
                <a class="underline" routerLink="/supply/settings/tokens">Get set up</a>
              </p>
            }
          </li>
          <li
            vbStep
            [position]="3"
            heading="Review its composition"
            i18n-heading
            [isDone]="steps.isCompositionReviewed"
          >
            @if (progress.deliveryBehind(); as behind) {
              <p class="text-undetermined flex items-start gap-2 text-sm">
                <vb-sign name="signAttention" class="mt-0.5" /> {{ behind }}
              </p>
            }
            <p class="text-sm" i18n>
              Vauban records what an artefact is made of once it is pushed. Review it in
              <a class="underline" routerLink="/supply/artefacts">Artefacts</a>
            </p>
          </li>
          <li
            vbStep
            [position]="4"
            heading="Preview what policy blocks"
            i18n-heading
            [isDone]="steps.isPolicySet"
          >
            <p class="text-sm" i18n>
              Write the rules a pull must meet, and see what a rule would block before you save it,
              in
              <a class="underline" routerLink="/supply/policies">Policies</a>
            </p>
            <p class="bg-muted rounded-md px-3 py-2 text-sm" i18n>
              The rules Vauban starts with refuse no artefact for its vulnerabilities, not even a
              critical one. Policies has a rule to copy that does.
            </p>
          </li>
          <li
            vbStep
            [position]="5"
            heading="Turn on enforcement"
            i18n-heading
            [isDone]="steps.isEnforcementTurnedOn"
          >
            <p class="text-sm" i18n>
              Turn it on for a repository from its page in
              <a class="underline" routerLink="/supply/repositories">Repositories</a>, once you have
              seen what it would refuse, or declare the enforce rule on it in the chart.
            </p>
          </li>
        </ol>
      }
    </section>
    @if (progress.built(); as built) {
      <vb-works [steps]="built" class="mt-16 w-2/5 max-w-172 shrink-0 self-start max-xl:hidden" />
    }
  `,
})
export class GetStarted implements OnInit {
  protected readonly progress = inject(InstallProgress);

  protected readonly placeholders = ['w-2/5', 'w-11/20', 'w-9/20', 'w-3/5', 'w-1/2'];

  ngOnInit(): void {
    void this.progress.load();
  }
}
