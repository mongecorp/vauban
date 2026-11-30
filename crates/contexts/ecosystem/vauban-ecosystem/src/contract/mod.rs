/// The packaging world an artefact belongs to: a facet, never a branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ecosystem {
    Oci,
}
