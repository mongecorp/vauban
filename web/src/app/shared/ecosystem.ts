import { components } from '@contract';

type Ecosystem = components['schemas']['EcosystemView'];

const NAMES: Readonly<Record<Ecosystem, string>> = {
  oci: 'OCI',
  npm: 'npm',
  maven: 'Maven',
  cargo: 'Cargo',
};

/** Every ecosystem Vauban holds, as the server names them. */
export const ECOSYSTEMS = Object.keys(NAMES) as readonly Ecosystem[];

/** An ecosystem's own name, in the case it writes it; one not known is said as the server names it. */
export function ecosystemSaid(ecosystem: string): string {
  return NAMES[ecosystem as Ecosystem] ?? ecosystem;
}
