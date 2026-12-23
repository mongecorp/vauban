import { components } from '@contract';

type HeldPackageView = components['schemas']['HeldPackageView'];

const NPM_TARBALL = 'application/vnd.vauban.npm.tarball+gzip';
const MAVEN_JAR = 'application/java-archive';
const MAVEN_POM = 'application/vnd.vauban.maven.pom+xml';

/** A package's version, as the ecosystem of what it is held as writes it. */
export function packageVersion({ name, version }: HeldPackageView, mediaType: string): string {
  return mediaType === MAVEN_JAR || isMavenPom(mediaType)
    ? `${name}:${version}`
    : `${name}@${version}`;
}

/** Whether the artefact is a Maven release that holds only its pom, which leaves nothing to judge. */
export function isMavenPom(mediaType: string): boolean {
  return mediaType === MAVEN_POM;
}

/** What an artefact is, in words; an image is said by its media type. */
export function mediaTypeSaid(mediaType: string): string {
  switch (mediaType) {
    case NPM_TARBALL:
      return $localize`npm package tarball`;
    case MAVEN_JAR:
      return $localize`Maven archive`;
    case MAVEN_POM:
      return $localize`Maven pom`;
    default:
      return mediaType;
  }
}
