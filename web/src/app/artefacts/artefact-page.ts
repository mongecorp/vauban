import { HttpErrorResponse } from '@angular/common/http';
import { computed, inject, Injectable, signal } from '@angular/core';
import { components } from '@contract';
import { ApiHome } from '@core/api-home/api-home';
import { expanded } from '@core/api-home/uri-template';
import { EmptyError, firstValueFrom, Observable, Subject, takeUntil } from 'rxjs';
import { ArtefactsService } from './artefacts.service';
import { Crossing } from './components/artefact-crossing';
import { PromotionRefusal } from './components/promotion-dialog';
import { packageVersion } from '@shared/named';

type Affordance = components['schemas']['Affordance'];
type ArtefactCompositionView = components['schemas']['ArtefactCompositionView'];
type ArtefactSignaturesView = components['schemas']['ArtefactSignaturesView'];
type ArtefactProvenanceView = components['schemas']['ArtefactProvenanceView'];
type ArtefactView = components['schemas']['ArtefactView'];
type ComparisonView = components['schemas']['ComparisonView'];
type FindingView = components['schemas']['FindingView'];
type ImageFindingsView = components['schemas']['ImageFindingsView'];
type IndexedImagesView = components['schemas']['IndexedImagesView'];
type PromotionPreviewView = components['schemas']['PromotionPreviewView'];
type PromotionTargetView = components['schemas']['PromotionTargetView'];
type PromotionTargetsView = components['schemas']['PromotionTargetsView'];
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
  /** Emits when the artefact being read is left for another. */
  private readonly left = new Subject<void>();

  readonly artefact = signal<ArtefactView | undefined>(undefined);
  readonly refusal = signal<Problem | undefined>(undefined);
  readonly verdicts = signal<RepositoryVerdictView[] | undefined>(undefined);
  readonly composition = signal<ArtefactCompositionView | undefined>(undefined);
  readonly signatures = signal<ArtefactSignaturesView | undefined>(undefined);
  readonly provenance = signal<ArtefactProvenanceView | undefined>(undefined);
  readonly findings = signal<FindingView[] | undefined>(undefined);
  /** How many of its components were compared with an advisory, as the findings say. */
  readonly comparison = signal<ComparisonView | undefined>(undefined);
  /** What is found in each image it lists, once read; undefined for what lists nothing. */
  readonly imageFindings = signal<ImageFindingsView[] | undefined>(undefined);
  /** The images it lists, once read; undefined for what lists nothing. */
  readonly images = signal<IndexedImagesView | undefined>(undefined);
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

  /** It lists images, each with its own composition, findings and waivers. */
  readonly isMultiArch = computed(() => !!this.artefact()?.links.images);

  /** A multi-arch image is made of nothing itself, but an SBOM may be supplied for it. */
  readonly hasComposition = computed(
    () => !this.isMultiArch() || this.suppliedCompositions().length > 0,
  );

  /** A multi-arch image has no finding of its own to waive, but may still be named by a waiver. */
  readonly hasWaivers = computed(
    () =>
      !this.isMultiArch() ||
      (this.waivers() ?? []).some((repository) => repository.waivers.length > 0),
  );

  /** How many findings it has, or its images have, one that several images share counting once. */
  readonly findingsCount = computed(() => {
    const images = this.imageFindings();
    if (!images) {
      return this.findings()?.length;
    }
    const found = images.flatMap((image) => image.findings);
    return new Set(
      found.map(({ advisory, component, path }) => JSON.stringify([advisory, component, path])),
    ).size;
  });
  /** Where it could be promoted, by the repository it would be promoted from. */
  readonly targets = signal<Readonly<Record<string, PromotionTargetsView>>>({});
  /** What policy said of each promotion previewed, by its source, then its target. */
  readonly previews = signal<Readonly<Record<string, Record<string, PromotionPreviewView>>>>({});
  /** The promotion being asked about, until it is made or dismissed. */
  readonly promoting = signal<{ from: string; target: PromotionTargetView } | undefined>(undefined);
  readonly promotionRefusal = signal<PromotionRefusal | undefined>(undefined);

  /** Its package and version, or an image's first tag after its repository's last segment. */
  readonly title = computed(() => {
    const artefact = this.artefact();
    const held = artefact?.placements[0];
    if (!held) {
      return undefined;
    }
    if (held.package) {
      return packageVersion(held.package, artefact.mediaType);
    }
    const name = held.repository.split('/').at(-1) ?? held.repository;
    const tag = held.tags[0];
    return tag ? `${name}:${tag}` : name;
  });

  /** A repository holding it says where it may be promoted. */
  readonly isPromotable = computed(
    () => this.artefact()?.placements.some((held) => !!held.links.promotionTargets) ?? false,
  );

  /** The server offers no verdict, composition or findings of it. */
  readonly isNothingToJudge = computed(() => {
    const links = this.artefact()?.links;
    return !!links && !links.verdicts && !links.composition && !links.findings;
  });

  /** Each repository holding it, with the verdict a pull from it would meet once read. */
  readonly holdings = computed(() =>
    (this.artefact()?.placements ?? []).map((placement) => ({
      placement,
      verdict: this.verdicts()?.find((verdict) => verdict.repository === placement.repository),
      isNothingToJudge: this.isNothingToJudge(),
    })),
  );

  /** How far it gets through the walls, where every repository holding it says the same. */
  readonly crossing = computed<Crossing | undefined>(() => {
    if (this.composition()?.quality === 'unknown') {
      return 'composition-unknown';
    }
    const verdicts = new Set(this.verdicts()?.map((verdict) => verdict.verdict));
    if (verdicts.size !== 1) {
      return undefined;
    }
    return verdicts.has('compliant')
      ? 'passed'
      : verdicts.has('non-compliant')
        ? 'refused'
        : undefined;
  });

  /** Each SBOM a repository was judged on, or would have been, in place of what Vauban could not
   * read, once each. */
  readonly suppliedCompositions = computed(() => {
    const supplied = (this.verdicts() ?? []).flatMap((verdict) =>
      verdict.supplied ? [verdict.supplied] : [],
    );
    return supplied.filter(
      (composition, at) => supplied.findIndex((each) => each.sbom === composition.sbom) === at,
    );
  });

  /** Reads the artefact at the address the home's template gives for `digest`, in place of the one
   * read before. */
  async load(digest: string): Promise<void> {
    this.leave();
    const template = this.home.affordances().artefact;
    if (!template) {
      if (this.home.isUnreadable()) {
        this.refusal.set(UNAVAILABLE);
      }
      return;
    }
    try {
      const href = expanded(template.href, { digest });
      const artefact = await this.answer(this.server.read(template.method, href));
      this.artefact.set(artefact);
      await Promise.all([
        this.judge(artefact.links.verdicts),
        this.compose(artefact.links.composition),
        this.verify(artefact.links.signatures),
        this.attest(artefact.links.provenance),
        this.find(artefact.links.findings),
        this.cover(artefact.links.waivers),
        this.list(artefact.links.images),
        ...artefact.placements.map((held) =>
          this.reach(held.repository, held.links.promotionTargets),
        ),
      ]);
    } catch (refusal) {
      if (refusal instanceof EmptyError) {
        return;
      }
      this.refusal.set(problemOf(refusal));
    }
  }

  /** Forgets the artefact read before, and whatever is still being read of it. */
  private leave(): void {
    this.left.next();
    this.artefact.set(undefined);
    this.refusal.set(undefined);
    this.verdicts.set(undefined);
    this.composition.set(undefined);
    this.signatures.set(undefined);
    this.provenance.set(undefined);
    this.findings.set(undefined);
    this.comparison.set(undefined);
    this.imageFindings.set(undefined);
    this.images.set(undefined);
    this.isShowingAllComponents.set(false);
    this.waivers.set(undefined);
    this.targets.set({});
    this.previews.set({});
    this.promoting.set(undefined);
    this.promotionRefusal.set(undefined);
  }

  /** What `request` answers, unless the artefact is left first. */
  private answer<T>(request: Observable<T>): Promise<T> {
    return firstValueFrom(request.pipe(takeUntil(this.left)));
  }

  private async compose(offered: Affordance | null | undefined): Promise<void> {
    if (offered) {
      this.composition.set(await this.answer(this.server.composition(offered)));
    }
  }

  private async attest(offered: Affordance | null | undefined): Promise<void> {
    if (offered) {
      this.provenance.set(await this.answer(this.server.provenance(offered)));
    }
  }

  private async verify(offered: Affordance | null | undefined): Promise<void> {
    if (offered) {
      this.signatures.set(await this.answer(this.server.signatures(offered)));
    }
  }

  /** Asks what policy would decide now of promoting from `from` into `target`, answering why when that is refused. */
  async preview(from: string, target: PromotionTargetView): Promise<Problem | undefined> {
    try {
      const foreseen = await this.answer(this.server.promotionPreview(target.links.preview));
      this.previews.update((previews) => ({
        ...previews,
        [from]: { ...previews[from], [target.repository]: foreseen },
      }));
      return undefined;
    } catch (refusal) {
      return refusal instanceof EmptyError ? undefined : problemOf(refusal);
    }
  }

  askToPromote(from: string, target: PromotionTargetView): void {
    this.promotionRefusal.set(undefined);
    this.promoting.set({ from, target });
  }

  dismissPromotion(): void {
    this.promoting.set(undefined);
  }

  /** Promotes as asked, under `tag`, answering the repository it is promoted into; a refusal stays
   * with the question. Leaving the artefact does not stop the promotion, whose end is then not said
   * of the next one. */
  async promote(tag: string): Promise<string | undefined> {
    const asked = this.promoting();
    const offered = asked?.target.links.promote;
    if (!asked || !offered) {
      return undefined;
    }
    const artefact = this.artefact();
    try {
      await firstValueFrom(this.server.promote(offered, tag));
      if (this.artefact() !== artefact) {
        return undefined;
      }
      this.promoting.set(undefined);
      return asked.target.repository;
    } catch (refusal) {
      if (this.artefact() === artefact) {
        this.promotionRefusal.set(problemOf(refusal));
      }
      return undefined;
    }
  }

  private async reach(from: string, offered: Affordance | null | undefined): Promise<void> {
    if (!offered) {
      return;
    }
    const reached = await this.answer(this.server.promotionTargets(offered));
    this.targets.update((all) => ({ ...all, [from]: reached }));
  }

  private async find(offered: Affordance | null | undefined): Promise<void> {
    if (offered) {
      const found = await this.answer(this.server.findings(offered));
      this.findings.set(found.findings);
      this.comparison.set(found.comparison ?? undefined);
      this.imageFindings.set(found.images ?? undefined);
    }
  }

  private async cover(offered: Affordance | null | undefined): Promise<void> {
    if (offered) {
      this.waivers.set((await this.answer(this.server.waivers(offered))).repositories);
    }
  }

  private async list(offered: Affordance | null | undefined): Promise<void> {
    if (offered) {
      this.images.set(await this.answer(this.server.images(offered)));
    }
  }

  private async judge(offered: Affordance | null | undefined): Promise<void> {
    if (offered) {
      this.verdicts.set((await this.answer(this.server.verdicts(offered))).verdicts);
    }
  }
}

function problemOf(refusal: unknown): Problem {
  const problem = refusal instanceof HttpErrorResponse ? (refusal.error as Problem | null) : null;
  return problem?.detail ? problem : UNAVAILABLE;
}
