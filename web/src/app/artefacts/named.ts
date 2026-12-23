import { components } from '@contract';

type HeldPackageView = components['schemas']['HeldPackageView'];

const NPM_TARBALL = 'application/vnd.vauban.npm.tarball+gzip';
const MAVEN_JAR = 'application/java-archive';

/** A package's version, as the ecosystem of what it is held as writes it. */
export function packageVersion({ name, version }: HeldPackageView, mediaType: string): string {
  return mediaType === MAVEN_JAR ? `${name}:${version}` : `${name}@${version}`;
}

/** What an artefact is, in words; an image is said by its media type. */
export function mediaTypeSaid(mediaType: string): string {
  switch (mediaType) {
    case NPM_TARBALL:
      return $localize`npm package tarball`;
    case MAVEN_JAR:
      return $localize`Maven archive`;
    default:
      return mediaType;
  }
}
