import { components } from '@contract';

type RepositoryKind = components['schemas']['RepositoryKindView'];

/** What leaving asks while the token `name` is shown once. */
export function tokenLeavingQuestion(name: string): string {
  return $localize`:@@leave.token:Leave? The token ${name}:name: is shown only here, and leaving loses it.`;
}

/** A repository among those offered, with its kind. */
export function repositoryOffered(repository: string, kind: RepositoryKind): string {
  switch (kind) {
    case 'virtual':
      return $localize`${repository}:repository: — virtual`;
    case 'remote':
      return $localize`${repository}:repository: — remote`;
    case 'local':
      return $localize`${repository}:repository: — local`;
  }
}
