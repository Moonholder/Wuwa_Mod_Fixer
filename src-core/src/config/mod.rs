// src-core/src/config/mod.rs
// Consolidated configuration module: schema, dHash index, loader, and dev watcher.

pub mod dhash_index;
pub mod loader;
pub mod schema;
#[cfg(debug_assertions)]
mod watcher;

pub use dhash_index::*;
pub use loader::*;
pub use schema::*;
