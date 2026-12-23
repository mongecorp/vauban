import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { components } from '@contract';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { lucideCircleCheck, lucideCircleX } from '@ng-icons/lucide';
import { TableImports } from '@shared/table';
import { outcomeSaid } from '../outcomes';

type AuditRecordReference = components['schemas']['AuditRecordReference'];
type AuditRecordView = components['schemas']['AuditRecordView'];

/** The record as a table, each reference by the name it carries now. */
@Component({
  selector: 'vb-audit-table',
  imports: [NgIcon, RouterLink, TableImports],
  providers: [provideIcons({ lucideCircleCheck, lucideCircleX })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div
      class="overflow-x-auto"
      role="region"
      aria-label="The audit record"
      i18n-aria-label
      tabindex="0"
    >
      <table vbTable class="min-w-160">
        <caption class="sr-only" i18n>
          The audit record, newest first
        </caption>
        <thead vbTableHead>
          <tr>
            <th vbHeaderCell scope="col" class="w-44" i18n>When</th>
            <th vbHeaderCell scope="col" i18n>Who</th>
            <th vbHeaderCell scope="col" i18n>What</th>
            <th vbHeaderCell scope="col" i18n>On</th>
            <th vbHeaderCell scope="col" class="w-32" i18n>Outcome</th>
          </tr>
        </thead>
        <tbody vbTableBody>
          @for (record of records(); track record.id) {
            <tr class="align-top">
              <td vbCell class="font-mono text-xs">{{ moment(record.recordedAt) }}</td>
              <td vbCell class="break-words">
                <div>{{ named(record.actor) }}</div>
                @if (record.token; as token) {
                  <div class="text-muted-foreground" i18n>through token {{ named(token) }}</div>
                }
                @if (record.authority.id !== record.actor.id) {
                  <div class="text-muted-foreground" i18n>
                    on the authority of {{ named(record.authority) }}
                  </div>
                }
                @if (record.delegation.length > 0) {
                  <div class="text-muted-foreground" i18n>
                    delegated through {{ delegation(record.delegation) }}
                  </div>
                }
              </td>
              <td vbCell class="break-words">
                <div>{{ record.action }}</div>
                <div class="text-muted-foreground font-mono text-xs">{{ record.event }}</div>
              </td>
              <td vbCell class="break-words">
                @if (record.repository; as repository) {
                  <div>{{ named(repository) }}</div>
                }
                @if (record.package; as package) {
                  <div class="break-all" i18n>package {{ package }}</div>
                }
                @if (record.tag; as tag) {
                  <div class="break-all" i18n>tag {{ tag }}</div>
                }
                @if (record.version; as version) {
                  <div class="break-all" i18n>version {{ version }}</div>
                }
                @if (record.artefact; as artefact) {
                  <div>
                    <a
                      class="font-mono text-xs underline"
                      [title]="artefact"
                      [routerLink]="['/supply/artefacts', artefact]"
                      >{{ short(artefact) }}</a
                    >
                  </div>
                }
                @if (record.principal; as principal) {
                  <div i18n>principal {{ named(principal) }}</div>
                }
                @if (record.waiver; as waiver) {
                  <div class="font-mono text-xs break-all" i18n>waiver {{ waiver }}</div>
                }
              </td>
              <td vbCell>
                <div class="flex items-center gap-1">
                  <ng-icon
                    [name]="record.outcome === 'denied' ? 'lucideCircleX' : 'lucideCircleCheck'"
                    aria-hidden="true"
                  />
                  {{ outcome(record.outcome) }}
                </div>
                @if (record.decisionReference; as reference) {
                  <div>
                    <a
                      class="text-muted-foreground font-mono text-xs break-all underline"
                      [routerLink]="['/supply/denials', reference]"
                      >{{ reference }}</a
                    >
                  </div>
                }
              </td>
            </tr>
          }
        </tbody>
      </table>
    </div>
  `,
})
export class AuditTable {
  public readonly records = input.required<AuditRecordView[]>();

  protected moment(recordedAt: string): string {
    const moment = recordedAt.slice(0, 19).replace('T', ' ');
    return $localize`${moment}:moment: UTC`;
  }

  protected named(reference: AuditRecordReference): string {
    return reference.name ?? $localize`no longer named · ${reference.id}:id:`;
  }

  protected outcome(outcome: string): string {
    return outcomeSaid(outcome);
  }

  protected short(digest: string): string {
    return digest.slice(0, 'sha256:'.length + 12);
  }

  protected delegation(references: AuditRecordReference[]): string {
    return references.map((reference) => this.named(reference)).join(', ');
  }
}
