const sign = (path: string) =>
  `<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square"><path d="${path}"/></svg>`;

export const signCheck = sign('M2.5 8.5 6.3 12.3 13.5 4');
export const signCross = sign('M3.5 3.5l9 9M12.5 3.5l-9 9');
export const signAttention = sign('M8 2v8M8 12.6v2');
export const signQuestion = sign('M4.5 5.5V3h7v4.2L8 8.8V11M8 13v1.6');
export const signDash = sign('M3.5 8h9');
export const signPending = sign('M2 8h2M7 8h2M12 8h2');
export const signAttached = sign('M6 10 10 6M7 4.5 9.5 2 14 6.5 11.5 9M4.5 7 2 9.5 6.5 14 9 11.5');
export const signKey = sign('M9 7l5-5M11.5 4.5l2 2M2.5 10.2l3-3 3.3 3.3-3 3z');
export const signPlus = sign('M8 3v10M3 8h10');
export const signRevoke = sign(
  'M8 2.25a5.75 5.75 0 1 0 0 11.5a5.75 5.75 0 1 0 0-11.5M4.2 4.2l7.6 7.6',
);
export const signRename = sign('M3 13l.7-3.2 7-7 2.5 2.5-7 7zM9 4.5l2.5 2.5');
export const signReset = sign('M13 8a5 5 0 1 1-1.6-3.7M12 1.8v3h-3');
export const signRestore = sign('M3 6.5h6.5a3.5 3.5 0 0 1 0 7H6M5.8 3.5l-3 3 3 3');
