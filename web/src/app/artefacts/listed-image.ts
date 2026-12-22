import { components } from '@contract';
import { limitSaid } from '@shared/size';
import { unevaluableBecause } from './verdicts';

export type ListedImage = components['schemas']['ListedImageView'];

const NOT_AN_IMAGE = 'lists-what-is-no-image';
const TOO_LARGE = 'lists-what-is-too-large';
const ATTESTATION_TOO_LARGE = 'attestation-too-large';

/** Which of what a multi-arch image lists a refusal concerns, and how large it may be, as one
 * sentence. */
export function listedImageSaid(
  image: ListedImage,
  reason?: string | null,
  readAtMost?: number | null,
): string {
  const digest = shortDigest(image);
  if (reason === ATTESTATION_TOO_LARGE && readAtMost) {
    return $localize`It is ${digest}:digest:; one attestation may be at most ${limitSaid(readAtMost)}:limit:.`;
  }
  if (reason === NOT_AN_IMAGE || reason === TOO_LARGE) {
    return $localize`It is ${digest}:digest:.`;
  }
  const platform = image.platform;
  return platform
    ? $localize`It concerns its ${platform}:platform: image.`
    : $localize`It concerns the image ${digest}:digest: it lists.`;
}

/** How large the attestations of a multi-arch image may be together, as one sentence. */
export function attestationsLimitSaid(readAtMost: number): string {
  return $localize`Together they may be at most ${limitSaid(readAtMost)}:limit:.`;
}

/** The images its repository does not hold, as one sentence. */
export function missingImagesSaid(missing: readonly ListedImage[]): string {
  const images = missing.map((image) => image.platform ?? shortDigest(image)).join(', ');
  return $localize`Missing: ${images}:images:.`;
}

/** The digest shortened as a page shows it, whole in its title. */
export function shortDigest(image: { digest: string }): string {
  return image.digest.slice(0, 'sha256:'.length + 12);
}

/** Why an artefact could not be judged for a promotion, in words. */
export function unpromotableBecause(reason: string): string {
  switch (reason) {
    case 'lists-no-image':
      return $localize`it lists no image`;
    case NOT_AN_IMAGE:
      return $localize`it lists something that is not an image`;
    case TOO_LARGE:
      return $localize`it lists something too large to be read`;
    case ATTESTATION_TOO_LARGE:
      return $localize`it lists an attestation too large to be read`;
    case 'attestations-too-large':
      return $localize`its attestations are too large to be read together`;
    case 'nests-too-deep':
      return $localize`its lists of images are nested too deeply`;
    case 'lists-too-many':
      return $localize`it lists too many images`;
    default:
      return unevaluableBecause(reason);
  }
}
