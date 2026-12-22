import { components } from '@contract';
import { unevaluableBecause } from './verdicts';

export type ListedImage = components['schemas']['ListedImageView'];

const NOT_AN_IMAGE = 'lists-what-is-no-image';

/** Which of what a multi-arch image lists a refusal concerns, as one sentence. */
export function listedImageSaid(image: ListedImage, reason?: string | null): string {
  const digest = image.digest.slice(0, 'sha256:'.length + 12);
  if (reason === NOT_AN_IMAGE) {
    return $localize`It is ${digest}:digest:.`;
  }
  const platform = image.platform;
  return platform
    ? $localize`It concerns its ${platform}:platform: image.`
    : $localize`It concerns the image ${digest}:digest: it lists.`;
}

/** Why an artefact held in `source` could not be judged for a promotion, in words. */
export function unpromotableBecause(reason: string, source: string): string {
  switch (reason) {
    case 'lists-no-image':
      return $localize`it lists no image`;
    case NOT_AN_IMAGE:
      return $localize`it lists something that is not an image`;
    case 'lists-what-is-not-held':
      return $localize`it lists an image that ${source}:repository: does not hold`;
    case 'nests-too-deep':
      return $localize`its lists of images are nested too deeply`;
    case 'lists-too-many':
      return $localize`it lists too many images`;
    default:
      return unevaluableBecause(reason);
  }
}
