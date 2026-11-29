//! A synthetic corpus at PRD scale: popularity follows a Zipf law, images skew to recent versions.

use std::collections::HashSet;
use std::io::Write;

use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use rand_distr::{Distribution, Normal, Zipf};

use crate::version::Ecosystem;

/// How big the corpus is; the defaults are SAD §10.3's fixture.
#[derive(Debug, Clone, clap::Args)]
pub struct Scale {
    #[arg(long, default_value_t = 500_000)]
    pub artefacts: usize,
    #[arg(long, default_value_t = 2_000_000)]
    pub components: usize,
    #[arg(long, default_value_t = 500_000)]
    pub advisories: usize,
    #[arg(long, default_value_t = 3.0)]
    pub ranges_per_advisory: f64,
    #[arg(long, default_value_t = 0.10)]
    pub released_share: f64,
    #[arg(long, default_value_t = 10)]
    pub verdict_depth: usize,
    /// Zipf exponent of advisories over package popularity.
    #[arg(long, default_value_t = 0.4)]
    pub advisory_skew: f64,
    /// Higher pushes fixes toward a package's oldest versions.
    #[arg(long, default_value_t = 10.0)]
    pub fix_age_exponent: f64,
    #[arg(long, default_value_t = 0.005)]
    pub unfixed_share: f64,
    #[arg(long, default_value_t = 7)]
    pub seed: u64,
}

pub struct Package {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub versions: Vec<String>,
    pub first_component_id: i64,
}

pub struct Catalogue {
    pub packages: Vec<Package>,
    by_ecosystem: Vec<(Ecosystem, std::ops::Range<usize>)>,
}

/// Distinct package names per ecosystem; their shares set how the component budget is spent.
const NAMES: [(Ecosystem, usize); 5] = [
    (Ecosystem::Debian, 35_000),
    (Ecosystem::Alpine, 15_000),
    (Ecosystem::RedHat, 25_000),
    (Ecosystem::Npm, 250_000),
    (Ecosystem::Maven, 80_000),
];

const POPULARITY_EXPONENT: f64 = 1.05;

impl Catalogue {
    pub fn generate(scale: &Scale) -> Catalogue {
        let total_names: usize = NAMES.iter().map(|(_, count)| count).sum();
        let mut packages = Vec::with_capacity(total_names);
        let mut by_ecosystem = Vec::new();
        let mut next_id = 1i64;
        for (ecosystem, names) in NAMES {
            let budget = scale.components * names / total_names;
            let counts = version_counts(names, budget);
            let start = packages.len();
            for (rank, count) in counts.into_iter().enumerate() {
                let versions = (0..count)
                    .map(|index| version_string(ecosystem, index))
                    .collect();
                packages.push(Package {
                    ecosystem,
                    name: format!("{}-pkg-{rank}", short(ecosystem)),
                    versions,
                    first_component_id: next_id,
                });
                next_id += count as i64;
            }
            by_ecosystem.push((ecosystem, start..packages.len()));
        }
        Catalogue {
            packages,
            by_ecosystem,
        }
    }

    pub fn range_of(&self, ecosystem: Ecosystem) -> std::ops::Range<usize> {
        self.by_ecosystem
            .iter()
            .find(|(candidate, _)| *candidate == ecosystem)
            .map(|(_, range)| range.clone())
            .expect("every ecosystem in NAMES has a range")
    }

    pub fn component_count(&self) -> usize {
        self.packages
            .iter()
            .map(|package| package.versions.len())
            .sum()
    }
}

/// Popular packages carry many versions, the long tail one or two; the total meets the budget.
fn version_counts(names: usize, budget: usize) -> Vec<usize> {
    let counts_for = |factor: f64| -> Vec<usize> {
        (0..names)
            .map(|rank| 1 + (factor * (1.0 + rank as f64 / 30.0).powf(-0.7)) as usize)
            .collect()
    };
    let (mut low, mut high) = (0.0, 10_000.0);
    for _ in 0..60 {
        let middle = (low + high) / 2.0;
        if counts_for(middle).iter().sum::<usize>() < budget {
            low = middle;
        } else {
            high = middle;
        }
    }
    counts_for(high)
}

fn short(ecosystem: Ecosystem) -> &'static str {
    match ecosystem {
        Ecosystem::Alpine => "apk",
        Ecosystem::Debian => "deb",
        Ecosystem::Maven => "mvn",
        Ecosystem::Npm => "npm",
        Ecosystem::RedHat => "rpm",
    }
}

/// Versions in ascending order for the ecosystem's own comparator, in its own idiom.
pub fn version_string(ecosystem: Ecosystem, index: usize) -> String {
    let (major, minor, patch) = (index / 100, (index / 10) % 10, index % 10);
    match ecosystem {
        Ecosystem::Debian if index % 7 == 3 => format!("{major}.{minor}.{patch}~rc1-1"),
        Ecosystem::Debian => format!("{major}.{minor}.{patch}-{}", 1 + index % 3),
        Ecosystem::Alpine => format!("{major}.{minor}.{patch}-r{}", index % 4),
        Ecosystem::RedHat => format!("{major}.{minor}.{patch}-{}.el9", 1 + index % 5),
        Ecosystem::Npm if index % 9 == 4 => format!("{major}.{minor}.{patch}-beta.{}", index % 3),
        Ecosystem::Npm => format!("{major}.{minor}.{patch}"),
        Ecosystem::Maven if index % 8 == 5 => format!("{major}.{minor}.{patch}.Final"),
        Ecosystem::Maven => format!("{major}.{minor}.{patch}"),
    }
}

fn path_for(package: &Package) -> String {
    match package.ecosystem {
        Ecosystem::Debian => "/var/lib/dpkg/status".to_owned(),
        Ecosystem::Alpine => "/lib/apk/db/installed".to_owned(),
        Ecosystem::RedHat => "/var/lib/rpm/rpmdb.sqlite".to_owned(),
        Ecosystem::Npm => format!("/app/node_modules/{}/package.json", package.name),
        Ecosystem::Maven => format!("/app/lib/{}.jar", package.name),
    }
}

pub fn write_components(catalogue: &Catalogue, out: &mut impl Write) -> std::io::Result<()> {
    for package in &catalogue.packages {
        for (offset, version) in package.versions.iter().enumerate() {
            let id = package.first_component_id + offset as i64;
            writeln!(
                out,
                "{id}\t{}\t{}\t{version}",
                package.ecosystem.name(),
                package.name
            )?;
        }
    }
    Ok(())
}

pub fn artefact_id(seed: u64, index: usize) -> uuid::Uuid {
    let mut rng =
        SmallRng::seed_from_u64(seed ^ (index as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    uuid::Builder::from_random_bytes(rng.random()).into_uuid()
}

/// One image: a base distribution's packages, and sometimes an npm or a Maven application.
pub fn write_artefact(
    catalogue: &Catalogue,
    scale: &Scale,
    index: usize,
    artefacts: &mut impl Write,
    composition: &mut impl Write,
) -> std::io::Result<()> {
    let mut rng = SmallRng::seed_from_u64(scale.seed.wrapping_add(index as u64 * 31));
    let id = artefact_id(scale.seed, index);
    let is_released = rng.random_bool(scale.released_share);
    writeln!(artefacts, "{id}\t0\t{is_released}")?;

    let distribution = match rng.random_range(0..100) {
        0..55 => Ecosystem::Debian,
        55..85 => Ecosystem::Alpine,
        _ => Ecosystem::RedHat,
    };
    let mut layers = vec![(distribution, sample_count(&mut rng, 120.0, 30.0))];
    if rng.random_bool(0.35) {
        layers.push((Ecosystem::Npm, sample_count(&mut rng, 180.0, 80.0)));
    }
    if rng.random_bool(0.20) {
        layers.push((Ecosystem::Maven, sample_count(&mut rng, 70.0, 30.0)));
    }
    for (ecosystem, count) in layers {
        for package in pick_packages(catalogue, ecosystem, count, &mut rng) {
            let version = recent_version(package, &mut rng);
            let component_id = package.first_component_id + version as i64;
            writeln!(composition, "{id}\t{component_id}\t{}", path_for(package))?;
        }
    }
    Ok(())
}

fn sample_count(rng: &mut SmallRng, mean: f64, deviation: f64) -> usize {
    let normal = Normal::new(mean, deviation).expect("the deviation is positive");
    normal.sample(rng).clamp(5.0, mean * 4.0) as usize
}

fn pick_packages<'c>(
    catalogue: &'c Catalogue,
    ecosystem: Ecosystem,
    count: usize,
    rng: &mut SmallRng,
) -> Vec<&'c Package> {
    let range = catalogue.range_of(ecosystem);
    let zipf = Zipf::new(range.len() as f64, POPULARITY_EXPONENT).expect("the range is not empty");
    let mut chosen = HashSet::with_capacity(count);
    let count = count.min(range.len());
    while chosen.len() < count {
        chosen.insert(range.start + zipf.sample(rng) as usize - 1);
    }
    chosen
        .into_iter()
        .map(|index| &catalogue.packages[index])
        .collect()
}

/// Images are mostly built from recent versions; the oldest are rare.
fn recent_version(package: &Package, rng: &mut SmallRng) -> usize {
    let count = package.versions.len();
    let age = (rng.random::<f64>().powi(3) * count as f64) as usize;
    count - 1 - age.min(count - 1)
}

/// One advisory: a CVE that each affected distribution and ecosystem states as its own range.
pub struct GeneratedAdvisory {
    pub external_id: String,
    pub severity: i16,
    pub ranges: Vec<GeneratedRange>,
}

pub struct GeneratedRange {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub introduced: String,
    pub fixed: Option<String>,
}

pub fn generate_advisory(catalogue: &Catalogue, scale: &Scale, id: i64) -> GeneratedAdvisory {
    let mut rng = SmallRng::seed_from_u64(scale.seed.wrapping_mul(7919).wrapping_add(id as u64));
    let severity = match rng.random_range(0..100) {
        0..10 => 4,
        10..40 => 3,
        40..80 => 2,
        _ => 1,
    };
    let range_count =
        1 + (rng.random::<f64>() * (scale.ranges_per_advisory - 1.0) * 2.0).round() as usize;
    let is_language = rng.random_bool(0.6);
    let ecosystems: Vec<Ecosystem> = if is_language {
        vec![if rng.random_bool(0.7) {
            Ecosystem::Npm
        } else {
            Ecosystem::Maven
        }]
    } else {
        vec![Ecosystem::Debian, Ecosystem::Alpine, Ecosystem::RedHat]
    };
    let rank_zipf =
        |len: usize| Zipf::new(len as f64, scale.advisory_skew).expect("the range is not empty");
    let primary_rank = {
        let range = catalogue.range_of(ecosystems[0]);
        rank_zipf(range.len()).sample(&mut rng) as usize - 1
    };
    let ranges = (0..range_count)
        .map(|index| {
            let ecosystem = ecosystems[index % ecosystems.len()];
            let range = catalogue.range_of(ecosystem);
            let rank = primary_rank.min(range.len() - 1);
            let package = &catalogue.packages[range.start + rank];
            affected_range(package, scale, &mut rng)
        })
        .collect();
    GeneratedAdvisory {
        external_id: format!("CVE-SYN-{id:07}"),
        severity,
        ranges,
    }
}

/// Most fixes are old, so recent images escape most advisories; a few have no fix yet.
fn affected_range(package: &Package, scale: &Scale, rng: &mut SmallRng) -> GeneratedRange {
    let count = package.versions.len();
    let introduced_index = if rng.random_bool(0.6) {
        0
    } else {
        rng.random_range(0..count / 2 + 1)
    };
    let introduced = if introduced_index == 0 {
        "0".to_owned()
    } else {
        package.versions[introduced_index].clone()
    };
    let fixed = (!rng.random_bool(scale.unfixed_share)).then(|| {
        let span = (count - introduced_index) as f64;
        let fixed_index = introduced_index
            + 1
            + (rng.random::<f64>().powf(scale.fix_age_exponent) * span) as usize;
        version_string(package.ecosystem, fixed_index)
    });
    GeneratedRange {
        ecosystem: package.ecosystem,
        name: package.name.clone(),
        introduced,
        fixed,
    }
}

pub fn write_advisory(
    advisory: &GeneratedAdvisory,
    id: i64,
    advisories: &mut impl Write,
    ranges: &mut impl Write,
) -> std::io::Result<()> {
    writeln!(
        advisories,
        "{id}\t{}\t{}",
        advisory.external_id, advisory.severity
    )?;
    for range in &advisory.ranges {
        let fixed = range.fixed.as_deref().unwrap_or("\\N");
        writeln!(
            ranges,
            "{id}\t{}\t{}\t{}\t{fixed}",
            range.ecosystem.name(),
            range.name,
            range.introduced
        )?;
    }
    Ok(())
}
