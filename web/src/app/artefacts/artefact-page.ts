import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { expanded } from '@core/api-home/uri-template';
import { firstValueFrom } from 'rxjs';
import { ArtefactsService } from './artefacts.service';
import { PromotionRefusal } from './components/promotion-dialog';
import { packageVersion } from './named';

type Affordance = components['schemas']['Affordance'];
type ArtefactCompositionView = components['schemas']['ArtefactCompositionView'];
type ArtefactView = components['schemas']['ArtefactView'];
type FindingView = components['schemas']['FindingView'];
type IndexedImageView = components['schemas']['IndexedImageView'];
type PromotionPreviewView = components['schemas']['PromotionPreviewView'];
type PromotionTargetView = components['schemas']['PromotionTargetView'];
type RepositoryWaiversView = components['schemas']['RepositoryWaiversView'];
type RepositoryVerdictView = components['schemas']['RepositoryVerdictView'];
type Problem = components['schemas']['Problem'];

const UNAVAILABLE: Problem = {
  type: 'about:blank',
  detail: $localize`The artefact cannot be read for now. Try again in a moment.`,
  status: 503,
};

/** One artefact, by its digest, and where it is held. */
@Injectable()
export class ArtefactPage {
  private readonly server = inject(ArtefactsService);
  private readonly home = inject(ApiHome);

  readonly artefact = signal<ArtefactView | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);
  readonly verdicts = signal<RepositoryVerdictView[] | undefined>(undefined);
  readonly composition = signal<ArtefactCompositionView | undefined>(undefined);
  readonly findings = signal<FindingView[] | undefined>(undefined);
  /** What it lists, once read; undefined for what lists nothing. */
  readonly images = signal<IndexedImageView[] | undefined>(undefined);
  readonly isShowingAllComponents = signal(false);

  /** The components with findings, which composition opens on, or every one once asked. */
  readonly shownComponents = computed(() => {
    const all = this.composition()?.components ?? [];
    const found = this.findings() ?? [];
    if (this.isShowingAllComponents() || found.length === 0) {
      return all;
    }
    const withFindings = new Set(found.map((finding) => finding.component));
    return all.filter((component) => withFindings.has(component.purl));
  });
  readonly waivers = signal<RepositoryWaiversView[] | undefined>(undefined);
  /** Where it could be promoted, by the repository it would be promoted from. */
  readonly targets = signal<Readonly<Record<string, PromotionTargetView[]>>>({});
  /** What policy said of each promotion previewed, by its source, then its target. */
  readonly previews = signal<Readonly<Record<string, Record<string, PromotionPreviewView>>>>({});
  /** The promotion being asked about, until it is made or dismissed. */
  readonly promoting = signal<{ from: string; target: PromotionTargetView } | undefined>(undefined);
  readonly promotionRefusal = signal<PromotionRefusal | undefined>(undefined);
  /** The tag each promotion made took, by its source, then its target. */
  readonly promoted = signal<Readonly<Record<string, Record<string, string>>>>({});

  /** Its package and version, or an image's first tag after its repository's last segment. */
  readonly title = computed(() => {
    const held = this.artefact()?.placements[0];
    if (!held) {
      return undefined;
    }
    if (held.package) {
      return packageVersion(held.package);
    }
    const name = held.repository.split('/').at(-1) ?? held.repository;
    const tag = held.tags[0];
    return tag ? `${name}:${tag}` : name;
  });

  /** A repository holding it says where it may be promoted. */
  readonly isPromotable = computed(
    () => this.artefact()?.placements.some((held) => !!held.links.promotionTargets) ?? false,
  );

  /** Each repository holding it, with the verdict a pull from it would meet once read. */
  readonly holdings = computed(() =>
    (this.artefact()?.placements ?? []).map((placement) => ({
      placement,
      verdict: this.verdicts()?.find((verdict) => verdict.repository === placement.repository),
    })),
  );

  /** Reads the artefact at the address the home's template gives for `digest`. */
  async load(digest: string): Promise<void> {
    const template = this.home.affordances().artefact;
    if (!template) {
      if (this.home.isUnreadable()) {
        this.refusal.set(UNAVAILABLE);
      }
      return;
    }
    try {
      const href = expanded(template.href, { digest });
      const artefact = await firstValueFrom(this.server.read(template.method, href));
      this.artefact.set(artefact);
      await Promise.all([
        this.judge(artefact.links.verdicts),
        this.compose(artefact.links.composition),
        this.find(artefact.links.findings),
        this.cover(artefact.links.waivers),
        this.list(artefact.links.images),
        ...artefact.placements.map((held) =>
          this.reach(held.repository, held.links.promotionTargets),
        ),
      ]);
    } catch (refusal) {
      this.refusal.set(problemOf(refusal));
    }
  }

  private async compose(offered: Affordance | null | undefined): Promise<void> {
    if (offered) {
      this.composition.set(await firstValueFrom(this.server.composition(offered)));
    }
  }

  /** Asks what policy would decide now of promoting from `from` into `target`. */
  async preview(from: string, target: PromotionTargetView): Promise<void> {
    try {
      const foreseen = await firstValueFrom(this.server.promotionPreview(target.links.preview));
      this.previews.update((previews) => ({
        ...previews,
        [from]: { ...previews[from], [target.repository]: foreseen },
      }));
    } catch (refusal) {
      this.refusal.set(problemOf(refusal));
    }
  }

  askToPromote(from: string, target: PromotionTargetView): void {
    this.promotionRefusal.set(undefined);
    this.promoting.set({ from, target });
  }

  dismissPromotion(): void {
    this.promoting.set(undefined);
  }

  /** Promotes as asked, under `tag`; a refusal stays with the question. */
  async promote(tag: string): Promise<void> {
    const asked = this.promoting();
    const offered = asked?.target.links.promote;
    if (!asked || !offered) {
      return;
    }
    try {
      await firstValueFrom(this.server.promote(offered, tag));
      const { from, target } = asked;
      this.promoted.update((made) => ({
        ...made,
        [from]: { ...made[from], [target.repository]: tag },
      }));
      this.promoting.set(undefined);
    } catch (refusal) {
      this.promotionRefusal.set(problemOf(refusal));
    }
  }

  private async reach(from: string, offered: Affordance | null | undefined): Promise<void> {
    if (!offered) {
      return;
    }
    const { targets } = await firstValueFrom(this.server.promotionTargets(offered));
    this.targets.update((reached) => ({ ...reached, [from]: targets }));
  }

  private async find(offered: Affordance | null | undefined): Promise<void> {
    if (offered) {
      this.findings.set((await firstValueFrom(this.server.findings(offered))).findings);
    }
  }

  private async cover(offered: Affordance | null | undefined): Promise<void> {
    if (offered) {
      this.waivers.set((await firstValueFrom(this.server.waivers(offered))).repositories);
    }
  }

  private async list(offered: Affordance | null | undefined): Promise<void> {
    if (offered) {
      this.images.set((await firstValueFrom(this.server.images(offered))).images);
    }
  }

  private async judge(offered: Affordance | null | undefined): Promise<void> {
    if (offered) {
      this.verdicts.set((await firstValueFrom(this.server.verdicts(offered))).verdicts);
    }
  }
}

function problemOf(refusal: unknown): Problem {
  const problem = refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
  return problem?.detail ? problem : UNAVAILABLE;
}
