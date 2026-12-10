import { ChangeDetectionStrategy, Component, inject, OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Snippet } from '@shared/snippet';
import { InstallProgress } from './install-progress';

/** Get started: five steps from a fresh install, each ticked by the install's state. */
@Component({
  selector: 'vb-get-started',
  imports: [RouterLink, Snippet],
  providers: [InstallProgress],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="flex max-w-3xl flex-col gap-6 p-6">
      <header class="flex flex-wrap items-baseline justify-between gap-2">
        <h1 class="text-2xl font-semibold" i18n>Get started</h1>
        @if (progress.steps()) {
          <p class="text-muted-foreground text-sm">
            <span i18n>{{ progress.done() }} of {{ progress.of() }}</span>
          </p>
        }
      </header>
      @if (progress.isNothingToSetUp()) {
        <p class="text-muted-foreground" i18n>There is nothing for you to set up.</p>
      }
      @if (progress.steps(); as steps) {
        <ol class="flex flex-col divide-y rounded-md border">
          <li class="flex flex-col gap-3 p-4">
            <h2 class="font-medium" i18n>1 · Create a repository</h2>
            @if (steps.isRepositoryCreated) {
              <p class="text-sm" i18n>✓ Done</p>
            } @else {
              <p class="text-sm" i18n>
                Declare one in the chart's <code>registry.repositories</code> value, then upgrade
                the release:
              </p>
              <vb-snippet
                [text]="progress.declaration()"
                names="the repository declaration"
                i18n-names
              />
            }
          </li>
          <li class="flex flex-col gap-3 p-4">
            <h2 class="font-medium" i18n>2 · Push an artefact</h2>
            @if (steps.isArtefactPushed) {
              <p class="text-sm" i18n>✓ Done</p>
            } @else {
              <p class="text-sm" i18n>Log in with a token, then push an image you already build:</p>
              <vb-snippet [text]="progress.login()" names="the docker login command" i18n-names />
              <vb-snippet [text]="progress.push()" names="the docker push command" i18n-names />
              @if (progress.canGetAToken()) {
                <p class="text-sm" i18n>
                  No token yet?
                  <a class="underline" routerLink="/supply/settings/tokens">Get set up</a>
                </p>
              }
            }
          </li>
          <li class="flex flex-col gap-3 p-4">
            <h2 class="font-medium" i18n>3 · Review its composition</h2>
            @if (steps.isCompositionReviewed) {
              <p class="text-sm" i18n>✓ Done</p>
            } @else {
              <p class="text-sm" i18n>
                Vauban records what an artefact is made of once it is pushed. Review it in
                <a class="underline" routerLink="/supply/artefacts">Artefacts</a>
              </p>
            }
          </li>
          <li class="flex flex-col gap-3 p-4">
            <h2 class="font-medium" i18n>4 · Preview what policy blocks</h2>
            @if (steps.isPolicySet) {
              <p class="text-sm" i18n>✓ Done</p>
            } @else {
              <p class="text-sm" i18n>
                Write the rules a pull must meet, and see what a rule would block before you save
                it, in
                <a class="underline" routerLink="/supply/policies">Policies</a>
              </p>
            }
          </li>
          <li class="flex flex-col gap-3 p-4">
            <h2 class="font-medium" i18n>5 · Turn on enforcement</h2>
            @if (steps.isEnforcementTurnedOn) {
              <p class="text-sm" i18n>✓ Done</p>
            } @else {
              <p class="text-sm" i18n>
                Turn it on for a repository from its page in
                <a class="underline" routerLink="/supply/repositories">Repositories</a>, once you
                have seen what it would refuse, or declare the enforce rule on it in the chart.
              </p>
            }
          </li>
        </ol>
        <p class="text-muted-foreground text-sm" i18n>
          This checklist is a view of real state. Doing any step from a terminal ticks it here.
        </p>
      }
    </section>
  `,
})
export class GetStarted implements OnInit {
  protected readonly progress = inject(InstallProgress);

  ngOnInit(): void {
    void this.progress.load();
  }
}
