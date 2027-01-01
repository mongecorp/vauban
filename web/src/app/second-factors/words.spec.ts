import { clearTranslations, loadTranslations } from '@angular/localize';
import { confirmSaid, passkeyCreationSaid, removeSaid, renameSaid } from './words';

describe('the second-factors vocabulary', () => {
  afterEach(() => clearTranslations());

  it('says the confirmation of an authenticator app, in English, the source language', () => {
    expect([confirmSaid(true), confirmSaid(false)]).toEqual(['Confirming…', 'Confirm']);
  });

  it('says the confirmation of an authenticator app in the translation keyed on its stable id', () => {
    loadTranslations({ 'totp.confirming': 'Confirmation…', 'totp.confirm': 'Confirmer' });

    expect([confirmSaid(true), confirmSaid(false)]).toEqual(['Confirmation…', 'Confirmer']);
  });

  it('says the creation of a passkey, in English, the source language', () => {
    expect([passkeyCreationSaid(true), passkeyCreationSaid(false)]).toEqual([
      'Waiting for your passkey…',
      'Create the passkey',
    ]);
  });

  it('says the creation of a passkey in the translation keyed on its stable id', () => {
    loadTranslations({
      'passkey.waiting': 'En attente de votre clé d’accès…',
      'passkey.create': 'Créer la clé d’accès',
    });

    expect([passkeyCreationSaid(true), passkeyCreationSaid(false)]).toEqual([
      'En attente de votre clé d’accès…',
      'Créer la clé d’accès',
    ]);
  });

  it('names the factor each action is for, in English, the source language', () => {
    expect([renameSaid('laptop'), removeSaid('laptop')]).toEqual([
      'Rename laptop',
      'Remove laptop…',
    ]);
  });

  it('names the factor each action is for in the translation keyed on its stable id', () => {
    loadTranslations({
      'second-factor.rename': 'Renommer {$label}',
      'second-factor.remove': 'Retirer {$label}…',
    });

    expect([renameSaid('laptop'), removeSaid('laptop')]).toEqual([
      'Renommer laptop',
      'Retirer laptop…',
    ]);
  });
});
