//! The outbound side of the security reports: what the server fetches for them, and the lists it
//! bundles.
//!
//! - [`Hibp`] asks Have I Been Pwned which breaches one email address is in, with the operator's
//!   own key. It is the only place an address leaves the server, and it is never logged, stored or
//!   put in an error here.
//! - [`Lists`] serves the breach, 2FA and passkey lists: fetched from their sources at most once
//!   an hour when an admin allows it, else the copies bundled in the release (`assets/reports`,
//!   copied from kemlock-core's `data/reports`).
//!
//! Every call has no redirects, a timeout and a cap on the body it reads.

mod bundled;
mod convert;
mod hibp;
mod lists;

pub use hibp::Hibp;
pub use lists::Lists;
