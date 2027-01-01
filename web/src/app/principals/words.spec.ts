import { clearTranslations, loadTranslations } from '@angular/localize';
import {
  approveSaid,
  endingSaid,
  declineSaid,
  invitationLinkSaid,
  issueResetLinkSaid,
  resetLinkLeavingQuestion,
  resetLinkSaid,
  withdrawResetLinkSaid,
  invitationLinkLeavingQuestion,
  policyChangeSaid,
  policySaid,
  principalKindSaid,
  resetFactorsSaid,
  signUpSaid,
  signUpSwitchSaid,
  withdrawSaid,
} from './words';

describe('the principals vocabulary', () => {
  afterEach(() => clearTranslations());

  it('says whether sign-up is open, in English, the source language', () => {
    expect([signUpSaid(true), signUpSaid(false)]).toEqual([
      'Sign-up is open.',
      'Sign-up is closed.',
    ]);
  });

  it('says whether sign-up is open in the translation keyed on its stable id', () => {
    loadTranslations({
      'sign-up.open': 'L’inscription est ouverte.',
      'sign-up.closed': 'L’inscription est fermée.',
    });

    expect([signUpSaid(true), signUpSaid(false)]).toEqual([
      'L’inscription est ouverte.',
      'L’inscription est fermée.',
    ]);
  });

  it('offers to turn sign-up the other way, in the translation keyed on its stable id', () => {
    loadTranslations({
      'sign-up.close': 'Fermer l’inscription',
      'sign-up.open-it': 'Ouvrir l’inscription',
    });

    expect([signUpSwitchSaid(true), signUpSwitchSaid(false)]).toEqual([
      'Fermer l’inscription',
      'Ouvrir l’inscription',
    ]);
  });

  it('says the second-factor policy, in English, the source language', () => {
    expect([policySaid(true), policySaid(false)]).toEqual([
      'Required of everyone.',
      'Left to each.',
    ]);
    expect([policyChangeSaid(true), policyChangeSaid(false)]).toEqual([
      'Leave to each',
      'Require of everyone',
    ]);
  });

  it('says the second-factor policy in the translation keyed on its stable id', () => {
    loadTranslations({
      'second-factor-policy.required': 'Exigé de tous.',
      'second-factor-policy.left': 'Laissé à chacun.',
      'second-factor-policy.leave': 'Laisser à chacun',
      'second-factor-policy.require': 'Exiger de tous',
    });

    expect([policySaid(true), policySaid(false)]).toEqual(['Exigé de tous.', 'Laissé à chacun.']);
    expect([policyChangeSaid(true), policyChangeSaid(false)]).toEqual([
      'Laisser à chacun',
      'Exiger de tous',
    ]);
  });

  it('says what kind of principal one is, in the translation keyed on its stable id', () => {
    loadTranslations({
      'principal-kind.person': 'personne',
      'principal-kind.service': 'compte de service',
    });

    expect([principalKindSaid('person'), principalKindSaid('service')]).toEqual([
      'personne',
      'compte de service',
    ]);
  });

  it('names each action on a principal for whom it is done, in English, the source language', () => {
    expect([
      withdrawSaid('sam'),
      approveSaid('robin'),
      declineSaid('robin'),
      resetFactorsSaid('jordan'),
      invitationLinkSaid('alex'),
    ]).toEqual([
      'Withdraw the invitation for sam…',
      'Approve robin',
      'Decline robin…',
      'Reset second factors of jordan…',
      'the invitation link for alex',
    ]);
  });

  it('names each action on a principal in the translation keyed on its stable id', () => {
    loadTranslations({
      'invitation.withdraw': 'Retirer l’invitation de {$name}',
      'sign-up-request.approve': 'Accepter {$name}',
      'sign-up-request.decline': 'Refuser {$name}',
      'principal.reset-factors': 'Réinitialiser les seconds facteurs de {$name}',
      'invitation.link': 'le lien d’invitation de {$name}',
    });

    expect([
      withdrawSaid('sam'),
      approveSaid('robin'),
      declineSaid('robin'),
      resetFactorsSaid('jordan'),
      invitationLinkSaid('alex'),
    ]).toEqual([
      'Retirer l’invitation de sam',
      'Accepter robin',
      'Refuser robin',
      'Réinitialiser les seconds facteurs de jordan',
      'le lien d’invitation de alex',
    ]);
  });

  it('names the reset link actions on a principal, in English, the source language', () => {
    expect([
      issueResetLinkSaid('jordan'),
      withdrawResetLinkSaid('jordan'),
      resetLinkSaid('jordan'),
      resetLinkLeavingQuestion('jordan'),
    ]).toEqual([
      'Issue a password reset link for jordan',
      'Withdraw the reset link for jordan…',
      'the reset link for jordan',
      'Leave? The reset link for jordan is shown only here, and leaving loses it.',
    ]);
  });

  it('asks before leaving an invitation link shown once, in English, the source language', () => {
    expect(invitationLinkLeavingQuestion('alex')).toBe(
      'Leave? The invitation link for alex is shown only here, and leaving loses it.',
    );
  });

  it('asks before leaving an invitation link shown once, as one sentence translated under its stable id', () => {
    loadTranslations({
      'leave.invitation-link':
        'Quitter ? Le lien d’invitation de {$name} n’est montré qu’ici, et partir le perd.',
    });

    expect(invitationLinkLeavingQuestion('alex')).toBe(
      'Quitter ? Le lien d’invitation de alex n’est montré qu’ici, et partir le perd.',
    );
  });

  const NOTHING = {
    sessions: 0,
    tokens: 0,
    administeredRepositories: [],
    signsInWithAPassword: true,
  };

  it('says plainly that a person holds no session and no token', () => {
    expect(endingSaid(NOTHING)).toBe(
      'They have no session open. They hold no token. Service accounts’ tokens are not theirs and keep working: revoke any they could have copied.',
    );
  });

  it('says one session and one token in the singular', () => {
    expect(endingSaid({ ...NOTHING, sessions: 1, tokens: 1 })).toBe(
      'Their session ends now. Their token is refused from its next request. Service accounts’ tokens are not theirs and keep working: revoke any they could have copied.',
    );
  });
});
