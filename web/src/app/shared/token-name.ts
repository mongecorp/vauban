import { components } from '@contract';

type Problem = components['schemas']['Problem'];

const NAME_REFUSED = [
  'urn:vauban:problem:token-name-taken',
  'urn:vauban:problem:token-name-invalid',
];

/** Whether a token was refused for its name. */
export function isTokenNameRefused(problem: Problem | undefined): problem is Problem {
  return problem !== undefined && NAME_REFUSED.includes(problem.type);
}
