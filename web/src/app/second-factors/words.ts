import { Outcome } from '@core/toasts/toasts';

/** The button that confirms an authenticator app, in words. */
export function confirmSaid(isSubmitting: boolean): string {
  return isSubmitting
    ? $localize`:@@totp.confirming:Confirming…`
    : $localize`:@@totp.confirm:Confirm`;
}

/** The button that creates a passkey, in words. */
export function passkeyCreationSaid(isSubmitting: boolean): string {
  return isSubmitting
    ? $localize`:@@passkey.waiting:Waiting for your passkey…`
    : $localize`:@@passkey.create:Create the passkey`;
}

export function renameSaid(label: string): string {
  return $localize`:@@second-factor.rename:Rename ${label}:label:`;
}

export function removeSaid(label: string): string {
  return $localize`:@@second-factor.remove:Remove ${label}:label:…`;
}

export function removeQuestion(label: string): string {
  return $localize`:@@second-factor.remove-question:Remove ${label}:label:?`;
}

/** What removing a factor ends, and whether it was the last. */
export function removeConsequence(isLast: boolean): string {
  return isLast
    ? $localize`:@@second-factor.remove-last:It is your last second factor: your password alone then signs you in.`
    : $localize`:@@second-factor.remove-consequence:It no longer finishes your sign-in. To use it again, you would add it again.`;
}

export function removalOutcome(label: string): Outcome {
  return {
    done: $localize`:@@second-factor.removed:${label}:label: is removed.`,
    refused: $localize`:@@second-factor.not-removed:Could not remove ${label}:label:.`,
  };
}

export function renamedSaid(label: string, name: string): string {
  return $localize`:@@second-factor.renamed:${label}:label: is now named ${name}:name:.`;
}
