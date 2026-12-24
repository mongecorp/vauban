import { TestBed } from '@angular/core/testing';
import { PASSKEYS } from '@core/passkeys/passkeys';
import { FreshProof, Sent } from './fresh-proof';

const REMOVE = { method: 'DELETE', href: '/offered/factor' };
const PROVE_WITH_CODE = { method: 'POST', href: '/offered/session-proof' };
const PROVE_WITH_PASSKEY = { method: 'POST', href: '/offered/passkey-proof-challenge' };
const VERIFY = { method: 'POST', href: '/offered/passkey-proof' };

const PROOF_REQUIRED = {
  type: 'urn:vauban:problem:second-factor-proof-required',
  detail: 'Prove it is you again to do this.',
  status: 403,
  affordances: { proveWithTotp: PROVE_WITH_CODE, proveWithPasskey: PROVE_WITH_PASSKEY },
};

const WRONG_CODE = { type: 'urn:vauban:problem:proof-refused', detail: 'Wrong code.', status: 403 };

describe('FreshProof', () => {
  let proof: FreshProof;
  let passkeys: { get: ReturnType<typeof vi.fn>; create: ReturnType<typeof vi.fn> };
  let answers: Map<string, Sent<unknown>[]>;
  let sent: { href: string; body?: object }[];

  /** Answers each address with what was queued for it, in order. */
  function send<T>(offered: { href: string }, body?: object): Promise<Sent<T>> {
    sent.push({ href: offered.href, body });
    return Promise.resolve(answers.get(offered.href)!.shift() as Sent<T>);
  }

  function queue(href: string, ...queued: Sent<unknown>[]) {
    answers.set(href, [...(answers.get(href) ?? []), ...queued]);
  }

  beforeEach(() => {
    passkeys = { get: vi.fn(), create: vi.fn() };
    TestBed.configureTestingModule({
      providers: [FreshProof, { provide: PASSKEYS, useValue: passkeys }],
    });
    proof = TestBed.inject(FreshProof);
    answers = new Map();
    sent = [];
  });

  it('settles a change the server makes at once with its answer', async () => {
    queue(REMOVE.href, { answer: 'removed' });

    const change = await proof.change(send, REMOVE, 'To remove Phone.');

    expect(change).toEqual({ answer: 'removed' });
    expect(proof.asked()).toBeUndefined();
  });

  it('holds a change the server holds for a proof, saying what it changes', async () => {
    queue(REMOVE.href, { problem: PROOF_REQUIRED });

    void proof.change(send, REMOVE, 'To remove Phone.');
    await Promise.resolve();

    expect(proof.asked()).toEqual({ change: 'To remove Phone.', refusal: PROOF_REQUIRED });
  });

  it('sends the held change again, with its body, once a code proves the session', async () => {
    queue(REMOVE.href, { problem: PROOF_REQUIRED }, { answer: 'removed' });
    queue(PROVE_WITH_CODE.href, { answer: null });
    const change = proof.change(send, REMOVE, 'To remove Phone.', { reason: 'lost' });
    await Promise.resolve();

    await proof.proveWithCode('654321');

    expect(await change).toEqual({ answer: 'removed' });
    expect(sent).toEqual([
      { href: REMOVE.href, body: { reason: 'lost' } },
      { href: PROVE_WITH_CODE.href, body: { code: '654321' } },
      { href: REMOVE.href, body: { reason: 'lost' } },
    ]);
    expect(proof.asked()).toBeUndefined();
  });

  it('sends the held change again once a passkey proves the session', async () => {
    queue(REMOVE.href, { problem: PROOF_REQUIRED }, { answer: 'removed' });
    queue(PROVE_WITH_PASSKEY.href, { answer: { options: { challenge: 'c' }, verify: VERIFY } });
    queue(VERIFY.href, { answer: null });
    passkeys.get.mockResolvedValue({ id: 'asserted' });
    const change = proof.change(send, REMOVE, 'To remove Phone.');
    await Promise.resolve();

    await proof.proveWithPasskey();

    expect(passkeys.get).toHaveBeenCalledWith({ challenge: 'c' });
    expect(await change).toEqual({ answer: 'removed' });
  });

  it('sends the held change again once a password proves the session of one holding no factor', async () => {
    const asking = {
      ...PROOF_REQUIRED,
      affordances: { proveWithPassword: PROVE_WITH_CODE },
    };
    queue(REMOVE.href, { problem: asking }, { answer: 'invited' });
    queue(PROVE_WITH_CODE.href, { answer: null });
    const change = proof.change(send, REMOVE, 'To invite alex.');
    await Promise.resolve();

    await proof.proveWithPassword('correct horse battery staple');

    expect(await change).toEqual({ answer: 'invited' });
    expect(sent[1]).toEqual({
      href: PROVE_WITH_CODE.href,
      body: { password: 'correct horse battery staple' },
    });
  });

  it('keeps the change held, and says why, when the proof is refused', async () => {
    queue(REMOVE.href, { problem: PROOF_REQUIRED });
    queue(PROVE_WITH_CODE.href, { problem: WRONG_CODE });
    void proof.change(send, REMOVE, 'To remove Phone.');
    await Promise.resolve();

    await proof.proveWithCode('000000');

    expect(proof.refusal()).toBe('Wrong code.');
    expect(proof.asked()?.change).toBe('To remove Phone.');
  });

  it('sends one proof while it is being proven, however often it is asked to', async () => {
    queue(REMOVE.href, { problem: PROOF_REQUIRED });
    queue(PROVE_WITH_CODE.href, { problem: WRONG_CODE });
    void proof.change(send, REMOVE, 'To remove Phone.');
    await Promise.resolve();

    const proven = proof.proveWithCode('000000');
    const isProving = proof.isProving();
    await Promise.all([proof.proveWithCode('000000'), proof.proveWithPasskey()]);
    await proven;

    expect(sent.map(({ href }) => href)).toEqual([REMOVE.href, PROVE_WITH_CODE.href]);
    expect(isProving).toBe(true);
    expect(proof.isProving()).toBe(false);
  });

  it('settles a held change as cancelled when the proof is given up', async () => {
    queue(REMOVE.href, { problem: PROOF_REQUIRED });
    const change = proof.change(send, REMOVE, 'To remove Phone.');
    await Promise.resolve();

    proof.cancel();

    expect(await change).toEqual({ isCancelled: true });
    expect(proof.asked()).toBeUndefined();
  });
});
