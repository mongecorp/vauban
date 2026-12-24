import { components } from '@contract';

type AffectedPlacementView = components['schemas']['AffectedPlacementView'];
type HeldPackageView = components['schemas']['HeldPackageView'];

const NPM_TARBALL = 'application/vnd.vauban.npm.tarball+gzip';
const MAVEN_JAR = 'application/java-archive';
const MAVEN_POM = 'application/vnd.vauban.maven.pom+xml';

/** A package's version, as the ecosystem of what it is held as writes it. */
export function packageVersion({ name, version }: HeldPackageView, mediaType: string): string {
  return mediaType === MAVEN_JAR || mediaType === MAVEN_POM
    ? `${name}:${version}`
    : `${name}@${version}`;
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

/** Each repository holding an artefact, once, though it may be held there as several versions. */
export function repositoriesOf(placements: readonly AffectedPlacementView[]): string {
  return [...new Set(placements.map((placement) => placement.repository))].join(', ');
}
