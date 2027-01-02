use time::OffsetDateTime;
use uuid::Uuid;
use vauban_composition::contract::{
    ArtefactCompositions, AwaitedCompositions, CompositionQuality, Uncomposed, UnknownReason,
};
use vauban_intel::contract::{
    AdvisoryRecords, ArtefactFindings, CurrentAdvisorySet, Matching, PublishedFinding,
};
use vauban_provenance::contract::SignatureStanding;
use vauban_registry::contract::Holding;
use vauban_storage::contract::Digest;

use super::page_judging::{JUDGED_AT_ONCE, digests_of};
use super::port::{
    ArtefactEvaluation, Claiming, DecideUnderDraft, ForeseeJudgement, ForeseeVerdict,
    InheritedPolicies, JudgeArtefact, Judgement, KeptVerdict, ProvenanceEvidence, SignedSupply,
    VerdictCache, VerdictKeys, Waivers, one_at_a_time,
};
use super::pull_enforcement::refusal;
use super::reaching_waivers::with_waivers_reaching;
use crate::domain::{
    ArtefactFacts, Decision, Finding, InheritedPolicy, Judged, JudgedFinding, Policy, RefusalKind,
    Severity, SupplyStanding, UnevaluableReason, Verdict, VerdictKey, Waiver,
};
use vauban_policy_contract::{PromotionDecision, PromotionGate, PromotionPreview, Unevaluable};

/// What judging reached: the verdict, until when it holds, and the findings it was judged on.
struct Reached {
    verdict: Verdict,
    valid_until: Option<OffsetDateTime>,
    findings: Vec<JudgedFinding>,
    signature: Option<SignatureStanding>,
    signed_index: Option<String>,
    supplied: Option<SupplyStanding>,
    is_judged_on_claims: bool,
    provenance_index: Option<String>,
    /// Whether an index listing the artefact was among what it was judged on.
    is_judged_on_an_index: bool,
    /// The kind of each rule refusing the artefact.
    refusing: Vec<RefusalKind>,
    /// Whether a signed SBOM may stand in for what Vauban knows of its components.
    is_supply_asked: bool,
}

/// An artefact judged against a repository's policy, as every input stands now.
pub struct ArtefactJudging<K, C, O, N, F, A, P, W, E, S> {
    pub keys: K,
    pub cache: C,
    pub compositions: O,
    pub awaited: N,
    pub findings: F,
    pub advisory_set: A,
    pub policies: P,
    pub waivers: W,
    pub provenance: E,
    pub supply: S,
}

#[derive(Debug, thiserror::Error)]
#[error("the artefact could not be judged: {0}")]
pub struct JudgingError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

impl<K, C, O, N, F, A, P, W, E, S> ArtefactJudging<K, C, O, N, F, A, P, W, E, S>
where
    K: VerdictKeys,
    C: VerdictCache,
    O: ArtefactCompositions,
    N: AwaitedCompositions,
    F: ArtefactFindings + AdvisoryRecords,
    A: CurrentAdvisorySet,
    P: InheritedPolicies,
    W: Waivers,
    E: ProvenanceEvidence,
    S: SignedSupply,
{
    /// The verdict cached under the current key, or the one judged now and kept there. The key is
    /// read before the inputs, so a verdict judged on newer inputs lands under an older key, which
    /// is already unreachable; but for the policy and the waiver set, whose versions it is judged
    /// by, and the indexes listing it, which can come back: a verdict whose indexes moved while it
    /// was judged, or judged on an index its key reads none of, is answered and not kept.
    pub async fn judge(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<Verdict, JudgingError> {
        let verdict = self
            .kept_or_judged(repository, authority, digest, pushed_at, now)
            .await?;
        self.refusal_unless_attachments_unread(
            verdict, repository, authority, digest, pushed_at, now,
        )
        .await
    }

    /// `verdict`, unless every rule refusing the artefact may yet be met by what is still to be
    /// read: what is attached to it, or an SBOM referring to it and that SBOM's signature, where its
    /// repository's policy judges them.
    pub(super) async fn refusal_unless_attachments_unread(
        &self,
        verdict: Verdict,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<Verdict, JudgingError> {
        let Verdict::NonCompliant { key, .. } = &verdict else {
            return Ok(verdict);
        };
        let (attachments_unread, supply_unread) = self
            .unread_judged(repository, authority, digest, key)
            .await?;
        if !attachments_unread && !supply_unread {
            return self
                .judged_again_if_read_since(verdict, repository, authority, digest, pushed_at, now)
                .await;
        }
        // Judged for the kinds of the rules refusing it; its verdict is answered only when none does.
        let reached = self
            .judged(
                key.clone(),
                repository,
                authority,
                digest,
                pushed_at,
                now,
                None,
            )
            .await?;
        let unread = Unread {
            attachments: attachments_unread,
            supply: supply_unread && reached.is_supply_asked,
            components: supply_unread,
        };
        if reached.refusing.is_empty() {
            return Ok(reached.verdict);
        }
        if !reached.refusing.iter().all(|kind| unread.may_meet(*kind)) {
            return Ok(verdict);
        }
        Ok(Verdict::Unevaluable {
            key: key.clone(),
            reason: UnevaluableReason::AttachmentsNotRead,
        })
    }

    /// Whether what is attached to the artefact, and an SBOM referring to it or that SBOM's
    /// signature, are still to be read, each only where its repository's policy judges it.
    async fn unread_judged(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        key: &VerdictKey,
    ) -> Result<(bool, bool), JudgingError> {
        let (_, policy) = self.policies.current().await.map_err(failed)?;
        let inherited = policy.by_reached(repository, authority);
        let attachments_unread = inherited.judges_attachments()
            && self
                .provenance
                .has_unread_attachments(digest, &key.repository)
                .await
                .map_err(failed)?;
        let supply_unread = inherited.judges_supply()
            && self
                .provenance
                .has_unread_referrers(digest, &key.repository)
                .await
                .map_err(failed)?;
        Ok((attachments_unread, supply_unread))
    }

    /// `refusal`, unless what it was judged from moved since: something was read while it was
    /// judged, and the artefact is judged again on that.
    async fn judged_again_if_read_since(
        &self,
        refusal: Verdict,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<Verdict, JudgingError> {
        let current = self
            .keys
            .current(repository, authority, digest)
            .await
            .map_err(failed)?;
        if is_judged_on_the_same_facts(refusal.key(), &current) {
            return Ok(refusal);
        }
        let reached = self
            .judged(current, repository, authority, digest, pushed_at, now, None)
            .await?;
        Ok(reached.verdict)
    }

    async fn kept_or_judged(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<Verdict, JudgingError> {
        let key = self
            .keys
            .current(repository, authority, digest)
            .await
            .map_err(failed)?;
        if let Some(cached) = self.cache.find(&key).await.map_err(failed)? {
            return Ok(cached);
        }
        let Reached {
            verdict,
            valid_until,
            is_judged_on_claims,
            is_judged_on_an_index,
            ..
        } = self
            .judged(key, repository, authority, digest, pushed_at, now, None)
            .await?;
        if verdict.is_provisional() {
            return Ok(verdict);
        }
        let listed = &verdict.key().signing_indexes;
        if is_judged_on_an_index && listed.is_empty() {
            return Ok(verdict);
        }
        if !listed.is_empty()
            && self
                .listing_moved(listed, repository, authority, digest)
                .await?
        {
            return Ok(verdict);
        }
        let kept = KeptVerdict {
            verdict,
            valid_until,
            is_judged_on_claims,
        };
        let held = self.cache.keep_among(std::slice::from_ref(&kept)).await;
        let held = held.map_err(failed)?;
        Ok(held.into_iter().next().unwrap_or(kept.verdict))
    }

    /// Whether the indexes listing the artefact are no longer those `listed` says.
    async fn listing_moved(
        &self,
        listed: &str,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
    ) -> Result<bool, JudgingError> {
        let now = self.keys.signing_indexes(repository, authority, digest);
        Ok(now.await.map_err(failed)? != listed)
    }

    /// The verdict `digest` reaches once `index`, arriving with it, is held in `repository`:
    /// judged now and kept nowhere, since no key reads that index yet.
    async fn judged_arriving(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        index: &Digest,
    ) -> Result<Verdict, JudgingError> {
        let now = OffsetDateTime::now_utc();
        let key = self
            .keys
            .current(repository, authority, digest)
            .await
            .map_err(failed)?;
        let judged = self.judged(
            key,
            repository,
            authority,
            digest,
            pushed_at,
            now,
            Some(index),
        );
        Ok(judged.await?.verdict)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "each is one input of the judgement"
    )]
    async fn judged(
        &self,
        key: VerdictKey,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        now: OffsetDateTime,
        arriving_with: Option<&Digest>,
    ) -> Result<Reached, JudgingError> {
        let composition = match self.evaluated(digest).await? {
            Ok(composition) => composition,
            Err(reason) => {
                return Ok(Reached {
                    verdict: Verdict::Unevaluable { key, reason },
                    valid_until: None,
                    findings: Vec::new(),
                    signature: None,
                    signed_index: None,
                    supplied: None,
                    is_judged_on_claims: false,
                    provenance_index: None,
                    is_judged_on_an_index: false,
                    refusing: Vec::new(),
                    is_supply_asked: false,
                });
            }
        };
        let (policy_version, policy) = self.policies.current().await.map_err(failed)?;
        let (waiver_set_version, waivers) = self.waivers.current(now).await.map_err(failed)?;
        let key = VerdictKey {
            policy_version,
            waiver_set_version,
            ..key
        };
        let inherited = policy.by_reached(repository, authority);
        let waits = self
            .waiting_on_attachments(&[(&inherited, &key, digest)])
            .await?;
        if waits == [true] {
            return Ok(Reached {
                verdict: Verdict::Unevaluable {
                    key,
                    reason: UnevaluableReason::AttachmentsNotRead,
                },
                valid_until: None,
                findings: Vec::new(),
                signature: None,
                signed_index: None,
                supplied: None,
                is_judged_on_claims: false,
                provenance_index: None,
                is_judged_on_an_index: false,
                refusing: Vec::new(),
                is_supply_asked: false,
            });
        }
        let facts = self
            .facts(
                &inherited,
                composition,
                waivers,
                repository,
                authority,
                digest,
                pushed_at,
                arriving_with,
            )
            .await?;
        let is_supply_asked = asked_of_an_sbom(&inherited, &facts).is_some();
        let (facts, claims_read_in) = self
            .on_signed_supply(&inherited, facts, digest, authority)
            .await?;
        let key = VerdictKey {
            advisory_set_version: claims_read_in.unwrap_or(key.advisory_set_version),
            ..key
        };
        let facts = with_waivers_reaching(facts, &self.findings)
            .await
            .map_err(failed)?;
        let verdict = inherited.judge(key, &facts, now);
        Ok(Reached {
            valid_until: inherited.holds_until(&verdict, &facts, now),
            verdict,
            findings: facts.judged_findings(now),
            signature: Some(facts.signature.clone()),
            signed_index: facts.signed_index.clone(),
            supplied: facts.supplied.clone(),
            is_judged_on_claims: claims_read_in.is_some(),
            provenance_index: inherited.provenance_index(&facts),
            is_judged_on_an_index: facts.signed_index.is_some()
                || !facts.index_provenances.is_empty(),
            refusing: inherited.refusing(&facts, now),
            is_supply_asked,
        })
    }

    /// `facts` judged on the signed SBOM standing in for a composition Vauban does not know, where
    /// `inherited` accepts one, with the advisory set its claims were read in; where `inherited`
    /// judges licences, which an SBOM states none of, the SBOM is named and stands in for nothing.
    pub(super) async fn on_signed_supply(
        &self,
        inherited: &Policy,
        facts: ArtefactFacts,
        digest: &Digest,
        authority: Uuid,
    ) -> Result<(ArtefactFacts, Option<i64>), JudgingError> {
        let Some(claiming) = asked_of_an_sbom(inherited, &facts) else {
            return Ok((facts, None));
        };
        let stand_in = self.supply.stand_in(digest, authority, claiming).await;
        let Some(stand_in) = stand_in.map_err(failed)? else {
            return Ok((facts, None));
        };
        if inherited.judges_licences() {
            let supplied = Some(SupplyStanding::LicencesUnstated(stand_in.supplied));
            return Ok((ArtefactFacts { supplied, ..facts }, None));
        }
        let facts = ArtefactFacts {
            findings: stand_in.findings.into_iter().map(judged_finding).collect(),
            supplied: Some(SupplyStanding::JudgedOn(stand_in.supplied)),
            ..facts
        };
        Ok((facts, Some(stand_in.advisory_set)))
    }

    /// The composition of an artefact also matched against the advisories, none for an artefact of
    /// a type nothing composes, or what it still lacks.
    async fn evaluated(
        &self,
        digest: &Digest,
    ) -> Result<Result<Option<CompositionQuality>, UnevaluableReason>, JudgingError> {
        let artefact = digest.to_string();
        let Some(composition) = self.compositions.quality(&artefact).await.map_err(failed)? else {
            return self.why_uncomposed(digest).await;
        };
        let matching = self.findings.matching_of(&artefact).await.map_err(failed)?;
        Ok(match unmatched(matching) {
            Some(reason) => Err(reason),
            None => Ok(Some(composition)),
        })
    }

    /// Whether each artefact is judged only once what is attached to it is read: it was never judged
    /// for the repository, a rule in force there judges its attachments, and one is still unread.
    pub(super) async fn waiting_on_attachments(
        &self,
        artefacts: &[(&Policy, &VerdictKey, &Digest)],
    ) -> Result<Vec<bool>, JudgingError> {
        let mut waiting = vec![false; artefacts.len()];
        let (positions, keys): (Vec<usize>, Vec<VerdictKey>) = artefacts
            .iter()
            .enumerate()
            .filter(|(_, (inherited, ..))| inherited.judges_attachments())
            .map(|(position, (_, key, _))| (position, (*key).clone()))
            .unzip();
        let ever_judged = self.cache.ever_judged_among(&keys).await.map_err(failed)?;
        for (position, _) in positions
            .into_iter()
            .zip(ever_judged)
            .filter(|(_, ever_judged)| !ever_judged)
        {
            let (_, key, digest) = artefacts[position];
            waiting[position] = self
                .provenance
                .has_unread_attachments(digest, &key.repository)
                .await
                .map_err(failed)?;
        }
        Ok(waiting)
    }

    /// What an artefact composition recorded nothing of lacks, or none for one of a type nothing
    /// composes, which is judged without.
    pub(super) async fn why_uncomposed(
        &self,
        digest: &Digest,
    ) -> Result<Result<Option<CompositionQuality>, UnevaluableReason>, JudgingError> {
        let uncomposed = self.awaited.why_uncomposed(digest).await.map_err(failed)?;
        Ok(match uncomposed {
            Uncomposed::Awaited => Err(UnevaluableReason::CompositionNotRecorded),
            Uncomposed::GivenUp => Err(UnevaluableReason::CompositionGivenUp),
            Uncomposed::Listing => Err(UnevaluableReason::CompositionUnknown),
            Uncomposed::Never => Ok(None),
        })
    }

    /// What judging `inherited` reads of an artefact composed and matched.
    #[expect(
        clippy::too_many_arguments,
        reason = "each is one input of the judgement"
    )]
    async fn facts(
        &self,
        inherited: &Policy,
        composition: Option<CompositionQuality>,
        waivers: Vec<Waiver>,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        arriving_with: Option<&Digest>,
    ) -> Result<ArtefactFacts, JudgingError> {
        let artefact = digest.to_string();
        let occurrences = if inherited.judges_licences() {
            self.compositions
                .occurrences(&artefact)
                .await
                .map_err(failed)?
        } else {
            Vec::new()
        };
        let evidence = match arriving_with {
            Some(index) => {
                let evidence = self
                    .provenance
                    .of_arriving(digest, repository, authority, index);
                evidence.await
            }
            None => self.provenance.of(digest, repository, authority).await,
        };
        let evidence = evidence.map_err(failed)?;
        Ok(ArtefactFacts {
            repository: repository.to_owned(),
            authority,
            waivers,
            is_composed: composition.is_some(),
            composition: composition.unwrap_or_else(nothing_composed),
            findings: self
                .findings
                .of(&artefact)
                .await
                .map_err(failed)?
                .into_iter()
                .map(judged_finding)
                .collect(),
            occurrences,
            signature: evidence.signature,
            trusted_by: evidence.trusted_by,
            signed_index: evidence.signed_index,
            provenance: evidence.provenance,
            index_provenances: evidence.index_provenances,
            aged_from: pushed_at,
            advisories_refreshed_at: self
                .advisory_set
                .refreshed_at()
                .await
                .map_err(failed)?
                .unwrap_or(OffsetDateTime::UNIX_EPOCH),
            supplied: None,
            artefact,
        })
    }
}

impl<K, C, O, N, F, A, P, W, E, S> JudgeArtefact for ArtefactJudging<K, C, O, N, F, A, P, W, E, S>
where
    K: VerdictKeys,
    C: VerdictCache,
    O: ArtefactCompositions,
    N: AwaitedCompositions,
    F: ArtefactFindings + AdvisoryRecords,
    A: CurrentAdvisorySet,
    P: InheritedPolicies,
    W: Waivers,
    E: ProvenanceEvidence,
    S: SignedSupply,
{
    async fn judge(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<Verdict, JudgingError> {
        ArtefactJudging::judge(self, repository, authority, digest, pushed_at, now).await
    }

    async fn is_awaiting_reading(
        &self,
        refusal: &Verdict,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
    ) -> Result<bool, JudgingError> {
        let Verdict::NonCompliant { key, denial } = refusal else {
            return Ok(false);
        };
        let (attachments_unread, supply_unread) = self
            .unread_judged(repository, authority, digest, key)
            .await?;
        if attachments_unread || supply_unread {
            return Ok(true);
        }
        if !denial.is_cleared_by_what_is_read() {
            return Ok(false);
        }
        let current = self.keys.current(repository, authority, digest);
        let current = current.await.map_err(failed)?;
        Ok(!is_judged_on_the_same_facts(key, &current))
    }

    /// Each input is read once for every [`JUDGED_AT_ONCE`]; where one cannot be, each of these is
    /// judged alone.
    async fn judge_among(
        &self,
        holdings: &[Holding],
        now: OffsetDateTime,
    ) -> Vec<Result<Verdict, JudgingError>> {
        let mut judged = Vec::with_capacity(holdings.len());
        for together in holdings.chunks(JUDGED_AT_ONCE) {
            match self.judged_among(together, now).await {
                Ok(verdicts) => judged.extend(verdicts.into_iter().map(Ok)),
                Err(_) => judged.extend(one_at_a_time(self, together, now).await),
            }
        }
        judged
    }
}

impl<K, C, O, N, F, A, P, W, E, S> ArtefactEvaluation
    for ArtefactJudging<K, C, O, N, F, A, P, W, E, S>
where
    K: VerdictKeys,
    C: VerdictCache,
    O: ArtefactCompositions,
    N: AwaitedCompositions,
    F: ArtefactFindings + AdvisoryRecords,
    A: CurrentAdvisorySet,
    P: InheritedPolicies,
    W: Waivers,
    E: ProvenanceEvidence,
    S: SignedSupply,
{
    async fn lacking(&self, digest: &Digest) -> Result<Option<UnevaluableReason>, JudgingError> {
        Ok(self.evaluated(digest).await?.err())
    }
}

impl<K, C, O, N, F, A, P, W, E, S> ForeseeVerdict for ArtefactJudging<K, C, O, N, F, A, P, W, E, S>
where
    K: VerdictKeys,
    C: VerdictCache,
    O: ArtefactCompositions,
    N: AwaitedCompositions,
    F: ArtefactFindings + AdvisoryRecords,
    A: CurrentAdvisorySet,
    P: InheritedPolicies,
    W: Waivers,
    E: ProvenanceEvidence,
    S: SignedSupply,
{
    /// The verdict cached under the current key, or the one judged now, kept nowhere.
    async fn foresee(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<Verdict, JudgingError> {
        let key = self
            .keys
            .current(repository, authority, digest)
            .await
            .map_err(failed)?;
        let verdict = match self.cache.find(&key).await.map_err(failed)? {
            Some(cached) => cached,
            None => {
                self.judged(key, repository, authority, digest, pushed_at, now, None)
                    .await?
                    .verdict
            }
        };
        self.refusal_unless_attachments_unread(
            verdict, repository, authority, digest, pushed_at, now,
        )
        .await
    }
}

impl<K, C, O, N, F, A, P, W, E, S> ForeseeJudgement
    for ArtefactJudging<K, C, O, N, F, A, P, W, E, S>
where
    K: VerdictKeys,
    C: VerdictCache,
    O: ArtefactCompositions,
    N: AwaitedCompositions,
    F: ArtefactFindings + AdvisoryRecords,
    A: CurrentAdvisorySet,
    P: InheritedPolicies,
    W: Waivers,
    E: ProvenanceEvidence,
    S: SignedSupply,
{
    async fn foresee_judgement(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<Judgement, JudgingError> {
        let key = self
            .keys
            .current(repository, authority, digest)
            .await
            .map_err(failed)?;
        let kept = self.cache.find(&key).await.map_err(failed)?;
        let Reached {
            verdict,
            findings,
            signature,
            signed_index,
            supplied,
            provenance_index,
            ..
        } = self
            .judged(key, repository, authority, digest, pushed_at, now, None)
            .await?;
        Ok(match kept {
            Some(kept) => Judgement {
                verdict: kept,
                findings,
                is_kept: true,
                signature,
                signed_index,
                supplied,
                provenance_index,
            },
            None => Judgement {
                verdict,
                findings,
                is_kept: false,
                signature,
                signed_index,
                supplied,
                provenance_index,
            },
        })
    }
}

impl<K, C, O, N, F, A, P, W, E, S> DecideUnderDraft
    for ArtefactJudging<K, C, O, N, F, A, P, W, E, S>
where
    K: VerdictKeys,
    C: VerdictCache,
    O: ArtefactCompositions,
    N: AwaitedCompositions,
    F: ArtefactFindings + AdvisoryRecords,
    A: CurrentAdvisorySet,
    P: InheritedPolicies,
    W: Waivers,
    E: ProvenanceEvidence,
    S: SignedSupply,
{
    async fn decide_under(
        &self,
        draft: &InheritedPolicy,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<Decision, JudgingError> {
        let holding = Holding {
            digest: digest.clone(),
            repository: repository.to_owned(),
            authority,
            is_released: false,
            aged_from: pushed_at,
        };
        let decided = self
            .decide_among(draft, std::slice::from_ref(&holding), now)
            .await?;
        Ok(decided
            .into_iter()
            .next()
            .expect("one decision is reached per holding"))
    }

    /// What every holding shares is read once; each artefact's facts in one read per input.
    async fn decide_among(
        &self,
        draft: &InheritedPolicy,
        holdings: &[Holding],
        now: OffsetDateTime,
    ) -> Result<Vec<Decision>, JudgingError> {
        let digests = digests_of(holdings);
        let advisory_set = self.advisory_set.version().await.map_err(failed)?;
        let waivers = self.waivers.live(now).await.map_err(failed)?;
        let qualities = self
            .compositions
            .quality_among(&digests)
            .await
            .map_err(failed)?;
        let read = self.page_facts(draft.policy(), waivers, &digests).await?;
        let mut decided = Vec::with_capacity(holdings.len());
        for holding in holdings {
            let artefact = holding.digest.to_string();
            let composition = match qualities.get(&artefact) {
                Some(composition) => Some(composition.clone()),
                None => match self.why_uncomposed(&holding.digest).await? {
                    Ok(nothing) => nothing,
                    Err(_) => {
                        decided.push(Decision::Unevaluable(UnevaluableReason::CompositionUnknown));
                        continue;
                    }
                },
            };
            let evidence = self
                .provenance
                .of(&holding.digest, &holding.repository, holding.authority)
                .await
                .map_err(failed)?;
            let inherited = draft.by_reached(&holding.repository, holding.authority);
            let facts = read.of(holding, composition, evidence);
            let (facts, claims_read_in) = self
                .on_signed_supply(&inherited, facts, &holding.digest, holding.authority)
                .await?;
            let facts = with_waivers_reaching(facts, &self.findings)
                .await
                .map_err(failed)?;
            let judged = Judged {
                repository: holding.repository.clone(),
                artefact,
                advisory_set: claims_read_in.unwrap_or(advisory_set),
            };
            decided.push(inherited.decide(&facts, judged, now));
        }
        Ok(decided)
    }
}

impl<K, C, O, N, F, A, P, W, E, S> PromotionGate for ArtefactJudging<K, C, O, N, F, A, P, W, E, S>
where
    K: VerdictKeys,
    C: VerdictCache,
    O: ArtefactCompositions,
    N: AwaitedCompositions,
    F: ArtefactFindings + AdvisoryRecords,
    A: CurrentAdvisorySet,
    P: InheritedPolicies,
    W: Waivers,
    E: ProvenanceEvidence,
    S: SignedSupply,
{
    async fn on_promotion(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        arriving_with: Option<&Digest>,
    ) -> PromotionDecision {
        let now = OffsetDateTime::now_utc();
        let judged = match arriving_with {
            Some(index) => {
                self.judged_arriving(repository, authority, digest, pushed_at, index)
                    .await
            }
            None => {
                self.judge(repository, authority, digest, pushed_at, now)
                    .await
            }
        };
        self.promotion_of(digest, judged).await
    }
}

impl<K, C, O, N, F, A, P, W, E, S> PromotionPreview
    for ArtefactJudging<K, C, O, N, F, A, P, W, E, S>
where
    K: VerdictKeys,
    C: VerdictCache,
    O: ArtefactCompositions,
    N: AwaitedCompositions,
    F: ArtefactFindings + AdvisoryRecords,
    A: CurrentAdvisorySet,
    P: InheritedPolicies,
    W: Waivers,
    E: ProvenanceEvidence,
    S: SignedSupply,
{
    async fn foresee_promotion(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        arriving_with: Option<&Digest>,
    ) -> PromotionDecision {
        let now = OffsetDateTime::now_utc();
        let judged = match arriving_with {
            Some(index) => {
                self.judged_arriving(repository, authority, digest, pushed_at, index)
                    .await
            }
            None => {
                self.foresee(repository, authority, digest, pushed_at, now)
                    .await
            }
        };
        self.promotion_of(digest, judged).await
    }
}

impl<K, C, O, N, F, A, P, W, E, S> ArtefactJudging<K, C, O, N, F, A, P, W, E, S>
where
    N: AwaitedCompositions,
{
    /// What promoting `digest` judged so does: what nothing composes is promoted as a compliant
    /// artefact is, where no rule refuses it.
    async fn promotion_of(
        &self,
        digest: &Digest,
        judged: Result<Verdict, JudgingError>,
    ) -> PromotionDecision {
        let is_composition_unknown = matches!(
            judged,
            Ok(Verdict::Unevaluable {
                reason: UnevaluableReason::CompositionUnknown,
                ..
            })
        );
        let is_never_composed = || async {
            matches!(
                self.awaited.why_uncomposed(digest).await,
                Ok(Uncomposed::Never)
            )
        };
        if is_composition_unknown && is_never_composed().await {
            return PromotionDecision::Promote;
        }
        promotion_decision(judged)
    }
}

/// What is still to be read of an artefact, as far as its policy judges it.
struct Unread {
    /// What is attached to it.
    attachments: bool,
    /// An SBOM referring to it, or its signature, where one may stand in for its components.
    supply: bool,
    /// An SBOM referring to it, or its signature.
    components: bool,
}

impl Unread {
    /// Whether reading it may meet a rule of `kind` refusing the artefact.
    fn may_meet(&self, kind: RefusalKind) -> bool {
        match kind {
            RefusalKind::Signature | RefusalKind::Provenance => self.attachments,
            RefusalKind::Components => self.components,
            RefusalKind::Finding | RefusalKind::Licence | RefusalKind::Composition => self.supply,
            RefusalKind::Age | RefusalKind::AdvisoryData => false,
        }
    }
}

/// Whether `judged` and `current` read the same facts of the artefact, whatever versions of the
/// policy, the waivers and the advisories they were judged under.
fn is_judged_on_the_same_facts(judged: &VerdictKey, current: &VerdictKey) -> bool {
    judged.artefact_facts_version == current.artefact_facts_version
        && judged.matched_facts_version == current.matched_facts_version
        && judged.provenance_revision == current.provenance_revision
        && judged.signing_indexes == current.signing_indexes
}

/// A promotion fails closed: anything but a compliant verdict refuses it.
fn promotion_decision(judged: Result<Verdict, JudgingError>) -> PromotionDecision {
    match judged {
        Ok(Verdict::Compliant { .. }) => PromotionDecision::Promote,
        Ok(Verdict::NonCompliant { denial, .. }) => PromotionDecision::Refuse(refusal(*denial)),
        Ok(Verdict::Unevaluable { reason, .. }) => {
            PromotionDecision::RefuseUnevaluable(unevaluable(reason))
        }
        Err(_) => PromotionDecision::RefuseUnavailable,
    }
}

fn unevaluable(reason: UnevaluableReason) -> Unevaluable {
    match reason {
        UnevaluableReason::CompositionUnknown => Unevaluable::CompositionUnknown,
        UnevaluableReason::CompositionNotRecorded => Unevaluable::CompositionNotRecorded,
        UnevaluableReason::FindingsNotMatched => Unevaluable::FindingsNotMatched,
        UnevaluableReason::AttachmentsNotRead => Unevaluable::AttachmentsNotRead,
        UnevaluableReason::CompositionGivenUp => Unevaluable::CompositionGivenUp,
        UnevaluableReason::MatchingGivenUp => Unevaluable::MatchingGivenUp,
        UnevaluableReason::CompositionPartial => Unevaluable::CompositionPartial,
        UnevaluableReason::ProvenanceUnverifiable => Unevaluable::ProvenanceUnverifiable,
        UnevaluableReason::PolicyInputsUnavailable => Unevaluable::PolicyInputsUnavailable,
    }
}

/// The composition of an artefact of a type nothing composes: none is known.
pub(super) fn nothing_composed() -> CompositionQuality {
    CompositionQuality::Unknown {
        reason: UnknownReason::NoPackageDatabase,
    }
}

/// What an SBOM must claim to stand in for the composition of an artefact under `inherited`; none
/// where its composition is known, or where no rule accepts one.
fn asked_of_an_sbom(inherited: &Policy, facts: &ArtefactFacts) -> Option<Claiming> {
    if !facts.is_composed && inherited.requires_known_components() {
        return Some(Claiming::SomethingInside);
    }
    let is_unknown = matches!(facts.composition, CompositionQuality::Unknown { .. });
    (is_unknown && inherited.accepts_signed_supply()).then_some(Claiming::SomethingCompared)
}

/// Why an artefact is not judged on its findings while matching it is as far as `matching` says.
pub(super) fn unmatched(matching: Matching) -> Option<UnevaluableReason> {
    match matching {
        Matching::Settled => None,
        Matching::Awaited => Some(UnevaluableReason::FindingsNotMatched),
        Matching::GivenUp => Some(UnevaluableReason::MatchingGivenUp),
    }
}

pub(super) fn judged_finding(published: PublishedFinding) -> Finding {
    let rated = published.scoring.stated().map(Severity::rated);
    Finding {
        advisory: published.advisory,
        component: published.component,
        path: published.path,
        severity: match (&published.severity, rated) {
            (None, Some(rated)) => rated,
            (stated, _) => Severity::as_stated(stated.as_deref()),
        },
        is_severity_stated: published.severity.is_some() || rated.is_some(),
        is_version_compared: published.is_version_compared,
        is_informational: published.is_informational,
        scoring: published.scoring,
        fixed_version: published.fixed_version,
    }
}

pub(super) fn failed(error: impl std::error::Error + Send + Sync + 'static) -> JudgingError {
    JudgingError(Box::new(error))
}
