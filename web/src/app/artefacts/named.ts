import { components } from '@contract';

type HeldPackageView = components['schemas']['HeldPackageView'];

const NPM_TARBALL = 'application/vnd.vauban.npm.tarball+gzip';

/** A package's version, as its ecosystem writes it. */
export function packageVersion({ name, version }: HeldPackageView): string {
  return `${name}@${version}`;
}

/** An ecosystem's own name, in the case it writes it. */
export function ecosystemSaid(ecosystem: string): string {
  return ecosystem === 'npm' ? 'npm' : ecosystem.toUpperCase();
}

/** What an artefact is, in words; an image is said by its media type. */
export function mediaTypeSaid(mediaType: string): string {
  return mediaType === NPM_TARBALL ? $localize`npm package tarball` : mediaType;
}
