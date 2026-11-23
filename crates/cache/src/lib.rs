//! Response caching: what may be kept (`policy`), and where (`store`: memory
//! in front of disk). Built on Pingora's cache, which does the HTTP side
//! (freshness, revalidation, serving stale, one fetch per missing object,
//! ranges); this crate decides and stores.

pub mod policy;
pub mod store;

pub use policy::{CacheSettings, KeyOptions, Override, QueryFilter, QueryMode, SiteCache, StatusTtl};
pub use store::{Store, StoreConfig};
