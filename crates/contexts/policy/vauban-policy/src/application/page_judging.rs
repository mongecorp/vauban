//! Judging a page of holdings at once: each reaches the verdict it would alone, from inputs read
//! once for the page.

use std::collections::{HashMap, HashSet};

use time::OffsetDateTime;
use vauban_composition::contract::{
    ArtefactCompositions, AwaitedCompositions, CompositionQuality, Occurrence,
};
use vauban_intel::contract::{
    AdvisoryRecords, ArtefactFindings, CurrentAdvisorySet, Matching, PublishedFinding,
};
use vauban_registry::contract::Holding;

use super::artefact_judging::{
    ArtefactJudging, JudgingError, failed, judged_finding, nothing_composed, unmatched,
};
use super::port::{
    Evidence, InheritedPolicies, KeptVerdict, ProvenanceEvidence, SignedSupply, VerdictCache,
    VerdictKeys, Waivers,
};
use super::reaching_waivers::with_waivers_reaching;
use crate::domain::{ArtefactFacts, Policy, UnevaluableReason, Verdict, VerdictKey, Waiver};

/// How many holdings are judged on inputs read together: it bounds the findings held in memory.
pub const JUDGED_AT_ONCE: usize = 100;

/// What judging reads of a page of artefacts composed and matched.
pub(super) struct PageFacts {
    waivers: Vec<Waiver>,
    advisories_refreshed_at: OffsetDateTime,
    occurrences: HashMap<String, Vec<Occurrence>>,
    findings: HashMap<String, Vec<PublishedFinding>>,
}

impl PageFacts {
    pub(super) fn of(
        &self,
        holding: &Holding,
        composition: Option<CompositionQuality>,
        evidence: Evidence,
    ) -> ArtefactFacts {
        let artefact = holding.digest.to_string();
        let findings = self.findings.get(&artefact).into_iter().flatten();
        ArtefactFacts {
            repository: holding.repository.clone(),
            authority: holding.authority,
            waivers: self.waivers.clone(),
            is_composed: composition.is_some(),
            composition: composition.unwrap_or_else(nothing_composed),
            findings: findings.cloned().map(judged_finding).collect(),
            occurrences: self.occurrences.get(&artefact).cloned().unwrap_or_default(),
            signature: evidence.signature,
            trusted_by: evidence.trusted_by,
            signed_index: evidence.signed_index,
            provenance: evidence.provenance,
            index_provenances: evidence.index_provenances,
            aged_from: holding.aged_from,
            advisories_refreshed_at: self.advisories_refreshed_at,
            supplied: None,
            artefact,
        }
    }
}

/// Each artefact `holdings` hold, once.
pub(super) fn digests_of(holdings: &[Holding]) -> Vec<String> {
    let digests: HashSet<String> = holdings
        .iter()
        .map(|holding| holding.digest.to_string())
        .collect();
    digests.into_iter().collect()
}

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
    /// The verdict of each holding, in their order: the one cached under its current key, or the
    /// one judged now and kept there unless the indexes listing it moved meanwhile.
    pub(super) async fn judged_among(
        &self,
        holdings: &[Holding],
        now: OffsetDateTime,
    ) -> Result<Vec<Verdict>, JudgingError> {
        let keys = self.keys.current_among(holdings).await.map_err(failed)?;
        let cached = self.cache.find_among(&keys).await.map_err(failed)?;
        let (unjudged, unjudged_keys): (Vec<Holding>, Vec<VerdictKey>) = holdings
            .iter()
            .zip(keys)
            .zip(&cached)
            .filter(|(_, cached)| cached.is_none())
            .map(|((holding, key), _)| (holding.clone(), key))
            .unzip();
        if unjudged.is_empty() {
            return Ok(cached.into_iter().flatten().collect());
        }
        let reached = self.reached_among(&unjudged, unjudged_keys, now).await?;
        let listed_now = self
            .keys
            .signing_indexes_among(&unjudged)
            .await
            .map_err(failed)?;
        let is_kept: Vec<bool> = reached
            .iter()
            .zip(&listed_now)
            .map(|(reached, listed_now)| {
                !reached.verdict.is_provisional()
                    && reached.verdict.key().signing_indexes == *listed_now
            })
            .collect();
        let kept: Vec<KeptVerdict> = reached
            .iter()
            .zip(&is_kept)
            .filter(|(_, is_kept)| **is_kept)
            .map(|(reached, _)| reached.clone())
            .collect();
        let kept = self.cache.keep_among(&kept).await.map_err(failed)?;
        let mut kept = kept.into_iter();
        let mut judged = reached.into_iter().zip(is_kept).map(|(reached, is_kept)| {
            if !is_kept {
                return reached.verdict;
            }
            kept.next().expect("each verdict kept is answered")
        });
        Ok(cached
            .into_iter()
            .map(|cached| {
                cached.unwrap_or_else(|| {
                    judged
                        .next()
                        .expect("each holding without a verdict was judged")
                })
            })
            .collect())
    }

    async fn reached_among(
        &self,
        holdings: &[Holding],
        keys: Vec<VerdictKey>,
        now: OffsetDateTime,
    ) -> Result<Vec<KeptVerdict>, JudgingError> {
        let evaluated = self.evaluated_among(holdings).await?;
        let (policy_version, policy) = self.policies.current().await.map_err(failed)?;
        let (waiver_set_version, waivers) = self.waivers.current(now).await.map_err(failed)?;
        let read = self
            .page_facts(policy.policy(), waivers, &digests_of(holdings))
            .await?;
        let inherited: Vec<Policy> = holdings
            .iter()
            .map(|holding| policy.by_reached(&holding.repository, holding.authority))
            .collect();
        let evaluated = self
            .once_attachments_are_read(&inherited, holdings, &keys, evaluated)
            .await?;
        let mut reached = Vec::with_capacity(holdings.len());
        for (((holding, key), evaluated), inherited) in
            holdings.iter().zip(keys).zip(evaluated).zip(&inherited)
        {
            let composition = match evaluated {
                Ok(composition) => composition,
                Err(reason) => {
                    reached.push(KeptVerdict {
                        verdict: Verdict::Unevaluable { key, reason },
                        valid_until: None,
                        is_judged_on_claims: false,
                    });
                    continue;
                }
            };
            let evidence = self
                .provenance
                .of(&holding.digest, &holding.repository, holding.authority)
                .await
                .map_err(failed)?;
            let facts = read.of(holding, composition, evidence);
            let (facts, claims_read_in) = self
                .on_signed_supply(inherited, facts, &holding.digest, holding.authority)
                .await?;
            let facts = with_waivers_reaching(facts, &self.findings)
                .await
                .map_err(failed)?;
            let key = VerdictKey {
                policy_version,
                waiver_set_version,
                advisory_set_version: claims_read_in.unwrap_or(key.advisory_set_version),
                ..key
            };
            let verdict = inherited.judge(key, &facts, now);
            reached.push(KeptVerdict {
                valid_until: inherited.holds_until(&verdict, &facts, now),
                verdict,
                is_judged_on_claims: claims_read_in.is_some(),
            });
        }
        Ok(reached)
    }

    /// `evaluated`, an artefact that waits on what is attached to it lacking that.
    async fn once_attachments_are_read(
        &self,
        inherited: &[Policy],
        holdings: &[Holding],
        keys: &[VerdictKey],
        mut evaluated: Vec<Result<Option<CompositionQuality>, UnevaluableReason>>,
    ) -> Result<Vec<Result<Option<CompositionQuality>, UnevaluableReason>>, JudgingError> {
        let artefacts: Vec<_> = inherited
            .iter()
            .zip(keys)
            .zip(holdings)
            .map(|((inherited, key), holding)| (inherited, key, &holding.digest))
            .collect();
        let waiting = self.waiting_on_attachments(&artefacts).await?;
        for (evaluated, _) in evaluated
            .iter_mut()
            .zip(waiting)
            .filter(|(evaluated, is_waiting)| *is_waiting && evaluated.is_ok())
        {
            *evaluated = Err(UnevaluableReason::AttachmentsNotRead);
        }
        Ok(evaluated)
    }

    /// The composition of each artefact also matched against the advisories, or what it still
    /// lacks, in the order of `holdings`.
    async fn evaluated_among(
        &self,
        holdings: &[Holding],
    ) -> Result<Vec<Result<Option<CompositionQuality>, UnevaluableReason>>, JudgingError> {
        let digests = digests_of(holdings);
        let qualities = self.compositions.quality_among(&digests).await;
        let qualities = qualities.map_err(failed)?;
        let matchings = self.findings.matching_among(&digests).await;
        let matchings = matchings.map_err(failed)?;
        let mut evaluated = Vec::with_capacity(holdings.len());
        for holding in holdings {
            let artefact = holding.digest.to_string();
            evaluated.push(match qualities.get(&artefact) {
                None => self.why_uncomposed(&holding.digest).await?,
                Some(composition) => {
                    let matching = matchings.get(&artefact).copied();
                    match unmatched(matching.unwrap_or(Matching::Awaited)) {
                        Some(reason) => Err(reason),
                        None => Ok(Some(composition.clone())),
                    }
                }
            });
        }
        Ok(evaluated)
    }

    /// What judging by `policy` reads of `digests`, composed and matched.
    pub(super) async fn page_facts(
        &self,
        policy: &Policy,
        waivers: Vec<Waiver>,
        digests: &[String],
    ) -> Result<PageFacts, JudgingError> {
        let refreshed_at = self.advisory_set.refreshed_at().await.map_err(failed)?;
        let occurrences = if policy.judges_licences() {
            let occurrences = self.compositions.occurrences_among(digests).await;
            occurrences.map_err(failed)?
        } else {
            HashMap::new()
        };
        Ok(PageFacts {
            waivers,
            advisories_refreshed_at: refreshed_at.unwrap_or(OffsetDateTime::UNIX_EPOCH),
            occurrences,
            findings: self.findings.of_among(digests).await.map_err(failed)?,
        })
    }
}
