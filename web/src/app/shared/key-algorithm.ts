const ALGORITHMS: Readonly<Record<string, string>> = {
  'ecdsa-p256': 'ECDSA P-256',
  'ecdsa-p384': 'ECDSA P-384',
  'ecdsa-p521': 'ECDSA P-521',
  ed25519: 'Ed25519',
  rsa: 'RSA',
};

/** A key's algorithm as its standard names it; one not known is said as the server names it. */
export function algorithmSaid(algorithm: string | null | undefined): string {
  return algorithm ? (ALGORITHMS[algorithm] ?? algorithm) : '';
}
