import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { FrameState } from '../../frame-state';

const modes = () => ({ standalone: $localize`Standalone` }) as const;

/** Whether the install answers alone or federated, and the advisory set verdicts stand on. */
@Component({
  selector: 'vb-install-footer',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (frame.view(); as view) {
      <p
        class="text-muted-foreground px-2.5 text-[11px] leading-normal group-data-[collapsible=icon]:hidden"
        i18n
      >
        {{ modes[view.mode] }} · advisory set {{ view.advisorySet }}
      </p>
    }
  `,
})
export class InstallFooter {
  protected readonly frame = inject(FrameState);
  protected readonly modes = modes();
}
