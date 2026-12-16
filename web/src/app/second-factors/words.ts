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
  return $localize`:@@second-factor.remove:Remove ${label}:label:`;
}
