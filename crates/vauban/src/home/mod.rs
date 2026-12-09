mod identity;
mod install;
mod intel;
mod policy;
mod registry;

use vauban_api::HomeAffordances;

/// What the home names once every context has offered its own resources.
pub(crate) fn served() -> HomeAffordances {
    let mut home = HomeAffordances::default();
    identity::offer(&mut home);
    install::offer(&mut home);
    intel::offer(&mut home);
    policy::offer(&mut home);
    registry::offer(&mut home);
    home
}
