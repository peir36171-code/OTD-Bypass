//! Vendored subset of `warp-masque` used by OTD-Bypass.
//!
//! Upstream: https://github.com/akumaginkou/warp-proxy
//! Pinned commit: 6ceaefdce179c02df9116d7fac4de797ac678508
//!
//! Only the single-account registration, MASQUE tunnel and userspace
//! netstack are kept. The upstream pool, control API, rotation and SOCKS
//! front-end are intentionally not vendored: OTD-Bypass owns the lifecycle,
//! persistence, allowlist and fail-closed behaviour.

pub mod config;
pub mod doh;
pub mod error;
pub mod h2tunnel;
pub mod keys;
pub mod netstack;
pub mod register;
pub mod tls;
pub mod tunnel;

pub use config::WarpConfig;
pub use error::{Error, Result};
pub use keys::DeviceKeypair;
pub use netstack::NetHandle;
pub use register::{RegisterOptions, RegistrationClient};
pub use tunnel::{Transport, Tunnel};
