//! Response caching: what may be kept (`policy`), and where (`store`: memory
//! in front of disk). Built on Pingora's cache, which does the HTTP side
//! (freshness, revalidation, serving stale, one fetch per missing object,
//! ranges); this crate decides and stores, compresses on the way in
//! (`compress`), and keeps sites in development mode out of it
//! (`development`).

pub mod compress;
pub mod development;
pub mod policy;
pub mod store;

pub use compress::Compression;
pub use development::DevelopmentMode;
pub use policy::{CacheSettings, KeyOptions, Override, QueryFilter, QueryMode, SiteCache, StatusTtl};
pub use store::{Purge, Store, StoreConfig};
