//! EU Central DPP Registry sync adapter (ESPR Art. 13).

mod client;
mod config;
mod dashboard;
mod mapping;
mod token;

pub use client::EuRegistrySync;
pub use config::EuRegistrySyncConfig;

#[cfg(all(test, feature = "integration-tests"))]
mod drained;
#[cfg(test)]
mod published;
#[cfg(test)]
mod tests;
