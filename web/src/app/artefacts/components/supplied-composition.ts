import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { components } from '@contract';

type SuppliedCompositionView = components['schemas']['SuppliedCompositionView'];

/** That the composition was supplied as a signed SBOM, by whom, and the way to that SBOM. */
@Component({
  selector: 'vb-supplied-composition',
  imports: [RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let signer = supplied().signedBy;
    <p class="wrap-anywhere text-sm">
      <span>
        @if (signer.fingerprint) {
          <ng-container i18n
            >{isNeverRead(), select,
              true {Vauban does not read its composition}
              other {Vauban could not read its composition}

            }; it was supplied as an SBOM, signed with a key,
            {{ signer.fingerprint }}.</ng-container
          >
        } @else {
          <ng-container i18n
            >{isNeverRead(), select,
              true {Vauban does not read its composition}
              other {Vauban could not read its composition}

            }; it was supplied as an SBOM, signed by <bdi>{{ signer.identity }}</bdi>, identity
            issued by <bdi>{{ signer.issuer }}</bdi>.</ng-container
          >
        }</span
      >&ngsp;<a
        class="underline underline-offset-4"
        [routerLink]="['/supply/artefacts', supplied().sbom]"
        [title]="supplied().sbom"
        i18n
        >See the SBOM</a
      >
    </p>
  `,
})
export class SuppliedComposition {
  public readonly supplied = input.required<SuppliedCompositionView>();
  /** Whether Vauban reads nothing inside an artefact of this kind. */
  public readonly isNeverRead = input.required<boolean>();
}
