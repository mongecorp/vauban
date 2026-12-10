import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { components } from '@contract';
import { NgIcon, provideIcons } from '@ng-icons/core';
import { lucideCircleCheck, lucideCircleX } from '@ng-icons/lucide';

type AuditRecordReference = components['schemas']['AuditRecordReference'];
type AuditRecordView = components['schemas']['AuditRecordView'];

/** The record as a table, each reference by the name it carries now. */
@Component({
  selector: 'vb-audit-table',
  imports: [NgIcon],
  providers: [provideIcons({ lucideCircleCheck, lucideCircleX })],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <table class="w-full table-fixed text-left text-sm">
      <caption class="sr-only" i18n>
        The audit record, newest first
      </caption>
      <thead class="text-muted-foreground border-b text-xs uppercase">
        <tr>
          <th scope="col" class="w-44 p-2 font-semibold" i18n>When</th>
          <th scope="col" class="p-2 font-semibold" i18n>Who</th>
          <th scope="col" class="p-2 font-semibold" i18n>What</th>
          <th scope="col" class="p-2 font-semibold" i18n>On</th>
          <th scope="col" class="w-32 p-2 font-semibold" i18n>Outcome</th>
        </tr>
      </thead>
      <tbody class="divide-y">
        @for (record of records(); track record.id) {
          <tr class="align-top">
            <td class="p-2 font-mono text-xs">{{ moment(record.recordedAt) }}</td>
            <td class="p-2 break-words">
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
            <td class="p-2 break-words">
              <div>{{ record.action }}</div>
              <div class="text-muted-foreground font-mono text-xs">{{ record.event }}</div>
            </td>
            <td class="p-2 break-words">
              @if (record.repository; as repository) {
                <div>{{ named(repository) }}</div>
              }
              @if (record.artefact; as artefact) {
                <div class="font-mono text-xs break-all">{{ artefact }}</div>
              }
              @if (record.principal; as principal) {
                <div i18n>principal {{ named(principal) }}</div>
              }
              @if (record.waiver; as waiver) {
                <div class="font-mono text-xs break-all" i18n>waiver {{ waiver }}</div>
              }
            </td>
            <td class="p-2">
              <div class="flex items-center gap-1">
                <ng-icon
                  [name]="record.outcome === 'denied' ? 'lucideCircleX' : 'lucideCircleCheck'"
                  aria-hidden="true"
                />
                {{ record.outcome === 'denied' ? 'Denied' : 'Permitted' }}
              </div>
              @if (record.decisionReference; as reference) {
                <div class="text-muted-foreground font-mono text-xs break-all">{{ reference }}</div>
              }
            </td>
          </tr>
        }
      </tbody>
    </table>
  `,
})
export class AuditTable {
  public readonly records = input.required<AuditRecordView[]>();

  protected moment(recordedAt: string): string {
    const moment = recordedAt.slice(0, 19).replace('T', ' ');
    return $localize`${moment}:moment: UTC`;
  }

  protected named(reference: AuditRecordReference): string {
    return reference.name ?? `no longer named · ${reference.id}`;
  }

  protected delegation(references: AuditRecordReference[]): string {
    return references.map((reference) => this.named(reference)).join(', ');
  }
}
