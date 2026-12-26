import { Directive } from '@angular/core';

/** A table in the look every list shares: fixed layout, framed and rounded, a tinted head, rows divided. */
@Directive({
  selector: 'table[vbTable]',
  host: {
    class:
      'w-full table-fixed border-separate border-spacing-0 overflow-clip rounded-lg border text-left text-sm',
  },
})
export class Table {}

@Directive({
  selector: 'thead[vbTableHead]',
  host: { class: 'bg-muted text-xs tracking-wide uppercase' },
})
export class TableHead {}

@Directive({ selector: 'th[vbHeaderCell]', host: { class: 'p-3 font-semibold' } })
export class HeaderCell {}

@Directive({ selector: 'tbody[vbTableBody]' })
export class TableBody {}

@Directive({ selector: 'td[vbCell]', host: { class: 'border-t p-3' } })
export class Cell {}

export const TableImports = [Table, TableHead, HeaderCell, TableBody, Cell] as const;
