//! Policy's own `/api` routes, HATEOAS: a denial resolves forever at its reference.

mod denials;

pub use denials::{DenialsApi, denials_router, openapi};
