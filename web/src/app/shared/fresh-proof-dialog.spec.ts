import { TestBed } from '@angular/core/testing';
import { FreshProofDialog } from './fresh-proof-dialog';

const ASKED = {
  change: 'To create a token.',
  refusal: {
    type: 'urn:vauban:problem:second-factor-proof-required',
    detail: 'Prove it is you to make this change.',
    status: 403,
    affordances: { proveWithPassword: { method: 'POST', href: '/api/session/proof' } },
  },
};

describe('FreshProofDialog', () => {
  async function opened() {
    const fixture = TestBed.createComponent(FreshProofDialog);
    fixture.componentRef.setInput('asked', ASKED);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
    return fixture;
  }

  it('lets the person show the password they are typing as proof', async () => {
    const fixture = await opened();

    document.querySelector<HTMLButtonElement>('button[aria-controls="proof-password"]')!.click();
    fixture.detectChanges();

    expect(document.querySelector<HTMLInputElement>('#proof-password')!.type).toBe('text');
  });
});
