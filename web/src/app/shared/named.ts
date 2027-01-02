import { components } from '@contract';
import { ecosystemSaid } from './ecosystem';

type AffectedPlacementView = components['schemas']['AffectedPlacementView'];
type HeldPackageView = components['schemas']['HeldPackageView'];

const NPM_TARBALL = 'application/vnd.vauban.npm.tarball+gzip';
const MAVEN_JAR = 'application/java-archive';
const MAVEN_POM = 'application/vnd.vauban.maven.pom+xml';
const CARGO_CRATE = 'application/vnd.vauban.cargo.crate+gzip';
const OCI_MANIFEST = 'application/vnd.oci.image.manifest.v1+json';
const OCI_INDEX = 'application/vnd.oci.image.index.v1+json';
const DOCKER_MANIFEST = 'application/vnd.docker.distribution.manifest.v2+json';
const DOCKER_MANIFEST_LIST = 'application/vnd.docker.distribution.manifest.list.v2+json';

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
    case CARGO_CRATE:
      return $localize`Rust crate`;
    default:
      return mediaType;
  }
}

/** What kind of artefact it is, in a word or two; one not known is said by its ecosystem. */
export function kindSaid(mediaType: string, ecosystem: string): string {
  switch (mediaType) {
    case OCI_MANIFEST:
    case DOCKER_MANIFEST:
      return $localize`:@@artefact.kind.manifest:OCI manifest`;
    case OCI_INDEX:
    case DOCKER_MANIFEST_LIST:
      return $localize`:@@artefact.kind.index:OCI index`;
    case NPM_TARBALL:
    case MAVEN_JAR:
    case MAVEN_POM:
    case CARGO_CRATE:
      return mediaTypeSaid(mediaType);
    default:
      return ecosystemSaid(ecosystem);
  }
}

/** Each repository holding an artefact, once, though it may be held there as several versions. */
export function repositoriesOf(placements: readonly AffectedPlacementView[]): string {
  return [...new Set(placements.map((placement) => placement.repository))].join(', ');
}
