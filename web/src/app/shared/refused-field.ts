import { FieldTree, ValidationError } from '@angular/forms/signals';
import { components } from '@contract';

type Problem = components['schemas']['Problem'];

/** Says a refusal by the field it is about, which takes the focus, until the field is edited. */
export function refusedBy(
  field: FieldTree<string>,
  problem: Problem,
): ValidationError.WithFieldTree {
  field().focusBoundControl();
  return { kind: 'refused', message: problem.detail, fieldTree: field };
}
