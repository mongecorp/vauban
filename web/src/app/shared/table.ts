import { Directive } from '@angular/core';

/** A table in the look every list shares: fixed layout, ruled over its head, rows divided. */
@Directive({
  selector: 'table[vbTable]',
  host: {
    class: 'ruled w-full table-fixed border-separate border-spacing-0 text-left text-sm',
  },
})
export class Table {}

@Directive({
  selector: 'thead[vbTableHead]',
  host: { class: 'text-muted-foreground' },
})
export class TableHead {}

@Directive({
  selector: 'th[vbHeaderCell]',
  host: { class: 'column-title border-foreground border-b py-2 pr-4 align-bottom' },
})
export class HeaderCell {}

@Directive({ selector: 'tbody[vbTableBody]' })
export class TableBody {}

@Directive({ selector: 'td[vbCell]', host: { class: 'border-b py-3 pr-4 align-top' } })
export class Cell {}

export const TableImports = [Table, TableHead, HeaderCell, TableBody, Cell] as const;
