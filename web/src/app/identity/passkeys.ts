import { DOCUMENT, inject, InjectionToken } from '@angular/core';

/** WebAuthn options as the server sends them: the browser's own wrapped in `publicKey`. */
interface CeremonyOptions<T> {
  readonly publicKey: T;
}

/** The browser's passkeys, spoken in the JSON the server reads and writes. */
export interface Passkeys {
  get(options: object): Promise<object>;
  create(options: object): Promise<object>;
}

function browserPasskeys(credentials: CredentialsContainer): Passkeys {
  return {
    async get(options) {
      const { publicKey } = options as CeremonyOptions<PublicKeyCredentialRequestOptionsJSON>;
      const answer = await credentials.get({
        publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(publicKey),
      });
      return (answer as PublicKeyCredential).toJSON();
    },
    async create(options) {
      const { publicKey } = options as CeremonyOptions<PublicKeyCredentialCreationOptionsJSON>;
      const answer = await credentials.create({
        publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(publicKey),
      });
      return (answer as PublicKeyCredential).toJSON();
    },
  };
}

export const PASSKEYS = new InjectionToken<Passkeys>('passkeys', {
  factory: () => browserPasskeys(inject(DOCUMENT).defaultView!.navigator.credentials),
});
