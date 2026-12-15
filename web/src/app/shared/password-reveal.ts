import { ChangeDetectionStrategy, Component, computed, input, signal } from '@angular/core';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { lucideEye, lucideEyeOff } from '@ng-icons/lucide';
import { HlmInputGroupImports } from '@spartan-ng/helm/input-group';

/** Shows or hides the password typed in the field it controls; it never submits a form. */
@Component({
  selector: 'vb-password-reveal',
  imports: [HlmInputGroupImports, NgIcon],
  providers: [provideIcons({ lucideEye, lucideEyeOff })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <button
      hlmInputGroupButton
      size="icon-xs"
      type="button"
      [attr.aria-label]="isShown() ? hide : show"
      [attr.aria-pressed]="isShown()"
      [attr.aria-controls]="controls()"
      (click)="isShown.set(!isShown())"
    >
      <ng-icon [name]="isShown() ? 'lucideEyeOff' : 'lucideEye'" aria-hidden="true" />
    </button>
  `,
})
export class PasswordReveal {
  /** The id of the password field it shows or hides. */
  public readonly controls = input.required<string>();

  protected readonly isShown = signal(false);
  protected readonly show = $localize`Show password`;
  protected readonly hide = $localize`Hide password`;

  /** The type the field it controls takes. */
  readonly type = computed(() => (this.isShown() ? 'text' : 'password'));
}
