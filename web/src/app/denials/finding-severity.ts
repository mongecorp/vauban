import { components } from '@contract';
import { severitySaid } from '@shared/severity';

type DenialView = components['schemas']['DenialView'];

/** The severity of the finding behind a refusal, saying when the policy counted it as critical. */
export function findingSeveritySaid(denial: DenialView): string | undefined {
  if (!denial.severity) {
    return undefined;
  }
  if (denial.severity !== 'critical' || denial.isSeverityStated === true) {
    return severitySaid(denial.severity);
  }
  if (denial.isSeverityStated === false) {
    return $localize`no severity stated; counted as critical`;
  }
  return $localize`counted as critical`;
}
