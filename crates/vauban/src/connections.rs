//! How many PostgreSQL connections each entry point opens at most. The chart sizes an install by them.

/// What `serve` opens for the protocols and for the screens, whose slow reads are kept apart.
pub const PROTOCOLS: u32 = 10;
pub const PROTOCOLS_AUDIT: u32 = 5;
pub const SCREENS: u32 = 5;
pub const SCREENS_READS: u32 = 5;
pub const SCREENS_AUDIT: u32 = 3;
pub const SCREENS_AUDIT_READS: u32 = 2;

/// What `work` shares between the delivery under way and what it counts beside it.
pub const WORK: u32 = 6;
pub const WORK_AUDIT: u32 = 2;

/// What a run of `maintain`, or of the declaration, opens for one of its steps.
pub const TASK: u32 = 5;
pub const TASK_AUDIT: u32 = 2;
/// As the migration role: `maintain` in place of the audit record's, and `migrate`.
pub const TASK_MIGRATION: u32 = 2;
pub const MIGRATE: u32 = 1;

#[cfg(test)]
mod tests {
    use super::*;

    const CHART: &str = include_str!("../../../deploy/chart/vauban/templates/_helpers.tpl");
    const HEARING_ANNOUNCEMENTS: u32 = 1;

    #[test]
    fn the_chart_counts_what_a_serve_opens() {
        let protocols = PROTOCOLS + PROTOCOLS_AUDIT;
        let screens = SCREENS + SCREENS_READS + SCREENS_AUDIT + SCREENS_AUDIT_READS;
        let counted = format!(
            "$perServe := {} ",
            protocols + screens + HEARING_ANNOUNCEMENTS
        );
        assert!(CHART.contains(&counted), "{counted}");
    }

    #[test]
    fn the_chart_counts_what_the_tasks_open_at_once() {
        let maintain = TASK + TASK_AUDIT.max(TASK_MIGRATION);
        let declaration = TASK + TASK_AUDIT;
        let counted = format!("$tasks := {} ", maintain + declaration + MIGRATE);
        assert!(CHART.contains(&counted), "{counted}");
    }

    #[test]
    fn the_chart_counts_what_a_work_opens() {
        let counted = format!("$perWork := {} ", WORK + WORK_AUDIT);
        assert!(CHART.contains(&counted), "{counted}");
    }
}
