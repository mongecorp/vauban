import { Directive } from '@angular/core';

/** A table in the look every list shares: fixed layout, a ruled head, rows divided. */
@Directive({ selector: 'table[vbTable]', host: { class: 'w-full table-fixed text-left text-sm' } })
export class Table {}

@Directive({
  selector: 'thead[vbTableHead]',
  host: { class: 'text-muted-foreground border-b text-xs uppercase' },
})
export class TableHead {}

@Directive({ selector: 'th[vbHeaderCell]', host: { class: 'p-3 font-semibold' } })
export class HeaderCell {}

@Directive({ selector: 'tbody[vbTableBody]', host: { class: 'divide-y' } })
export class TableBody {}

@Directive({ selector: 'td[vbCell]', host: { class: 'p-3' } })
export class Cell {}

export const TableImports = [Table, TableHead, HeaderCell, TableBody, Cell] as const;
