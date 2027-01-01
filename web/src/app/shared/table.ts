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

@Directive({ selector: 'td[vbCell]', host: { class: 'border-b py-3 pr-4 align-top' } })
export class Cell {}

/** A cell of a list whose items are all as tall: two lines of text, centred. */
@Directive({
  selector: 'td[vbItemCell], th[vbItemCell]',
  host: { class: 'h-16 border-b py-2 pr-4 align-middle font-normal' },
})
export class ItemCell {}

export const TableImports = [Table, TableHead, HeaderCell, TableBody, Cell, ItemCell] as const;
