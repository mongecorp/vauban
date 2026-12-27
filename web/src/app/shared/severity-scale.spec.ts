import { TestBed } from '@angular/core/testing';
import { SeverityScale } from './severity-scale';

describe('SeverityScale', () => {
  async function shown(severity: string) {
    const fixture = TestBed.createComponent(SeverityScale);
    fixture.componentRef.setInput('severity', severity);
    await fixture.whenStable();
    const element = fixture.nativeElement as HTMLElement;
    return {
      said: element.textContent?.trim(),
      reached: element.querySelectorAll('[data-reached="true"]').length,
    };
  }

  it('says the severity beside the bars it reaches', async () => {
    expect(await shown('critical')).toEqual({ said: 'Critical', reached: 4 });
    expect(await shown('HIGH')).toEqual({ said: 'High', reached: 3 });
    expect(await shown('moderate')).toEqual({ said: 'Moderate', reached: 2 });
    expect(await shown('low')).toEqual({ said: 'Low', reached: 1 });
  });

  it('reaches no bar for a severity it does not know', async () => {
    expect(await shown('negligible')).toEqual({ said: 'negligible', reached: 0 });
  });
});
