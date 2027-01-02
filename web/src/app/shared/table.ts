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
})
export class TableHead {}

@Directive({
  selector: 'th[vbHeaderCell]',
  host: { class: 'column-name border-foreground border-b py-2 pr-4 align-bottom' },
})
export class HeaderCell {}

@Directive({ selector: 'tbody[vbTableBody]' })
export class TableBody {}

/** A cell of a row as tall as two lines of text, and centred in it. */
@Directive({
  selector: 'td[vbCell], th[vbCell]',
  host: { class: 'h-16 border-b py-2 pr-4 align-middle font-normal' },
})
export class Cell {}

export const TableImports = [Table, TableHead, HeaderCell, TableBody, Cell] as const;
