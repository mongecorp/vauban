//! Where a request came from and where its client reached this install, as the proxies in
//! front of it are trusted to say.

mod public_origin;
mod trusted_proxies;

pub use public_origin::PublicOrigin;
pub use trusted_proxies::{InvalidTrustedProxy, TrustedProxies};
