import { Clipboard } from '@angular/cdk/clipboard';
import {
  ChangeDetectionStrategy,
  Component,
  computed,
  ElementRef,
  inject,
  input,
  signal,
  viewChild,
} from '@angular/core';
import { HlmButtonImports } from '@spartan-ng/helm/button';

/** Text to paste elsewhere, with a copy button that names what it copies. */
@Component({
  selector: 'vb-snippet',
  imports: [HlmButtonImports],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="flex flex-col gap-2 rounded-md border p-3">
      <code class="font-mono text-sm break-all whitespace-pre-wrap">{{ text() }}</code>
      <div class="flex flex-wrap items-center gap-3">
        <button
          #copying
          hlmBtn
          variant="outline"
          size="sm"
          type="button"
          class="h-auto min-h-8 max-w-full py-1 text-left whitespace-normal"
          (click)="copy()"
          i18n
        >
          Copy {{ names() }}
        </button>
        <p role="status" class="text-muted-foreground text-sm">
          @if (hasCopied()) {
            <ng-container i18n>Copied {{ names() }}.</ng-container>
          }
        </p>
      </div>
    </div>
  `,
})
export class Snippet {
  private readonly clipboard = inject(Clipboard);
  private readonly copying = viewChild.required<ElementRef<HTMLButtonElement>>('copying');

  public readonly text = input.required<string>();
  /** What the copy button copies, as it reads after "Copy". */
  public readonly names = input.required<string>();

  private readonly copied = signal<string | undefined>(undefined);
  protected readonly hasCopied = computed(() => this.copied() === this.text());

  public focusCopy() {
    this.copying().nativeElement.focus();
  }

  protected copy() {
    this.copied.set(this.clipboard.copy(this.text()) ? this.text() : undefined);
  }
}
