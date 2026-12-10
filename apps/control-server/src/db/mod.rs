//! Database access. One module per aggregate; every function takes an
//! executor so callers decide transaction boundaries. Queries are
//! runtime-checked and covered by the integration tests (decision D19).

pub mod audit;
pub mod client_devices;
pub mod connect_codes;
pub mod devices;
pub mod enrollment;
pub mod grants;
pub mod groups;
pub mod invites;
pub mod privileges;
pub mod refresh_tokens;
pub mod sessions;
pub mod stats;
pub mod users;

use std::str::FromStr;

use harbor_proto::api::PageQuery;
use uuid::Uuid;

/// Parse a database enum label into its proto enum, treating corruption as an internal error.
pub(crate) fn parse_enum<T: FromStr>(label: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    T::from_str(label)
        .unwrap_or_else(|e| panic!("database returned unknown enum label `{label}`: {e:?}"))
}

/// Resolved pagination: keyset on time-ordered UUID v7 ids, newest first.
#[derive(Clone, Copy, Debug)]
pub struct Paging {
    /// Fetch rows with `id < before` (exclusive).
    pub before: Option<Uuid>,
    /// Page size.
    pub limit: i64,
}

impl Paging {
    /// Maximum page size.
    pub const MAX: u32 = 200;
    /// Default page size.
    pub const DEFAULT: u32 = 50;

    /// From query parameters; invalid cursors are reported as `None`.
    pub fn from_query(q: &PageQuery) -> Result<Self, &'static str> {
        let limit = q.limit.unwrap_or(Self::DEFAULT);
        if !(1..=Self::MAX).contains(&limit) {
            return Err("limit must be between 1 and 200");
        }
        let before = match &q.cursor {
            Some(c) => Some(Uuid::parse_str(c).map_err(|_| "invalid cursor")?),
            None => None,
        };
        Ok(Self {
            before,
            limit: i64::from(limit),
        })
    }

    /// Split an over-fetched page (`limit + 1` rows) into items and the next cursor.
    pub fn finish<T>(
        &self,
        mut rows: Vec<T>,
        id_of: impl Fn(&T) -> Uuid,
    ) -> (Vec<T>, Option<String>) {
        if rows.len() as i64 > self.limit {
            rows.truncate(self.limit as usize);
            let next = rows.last().map(|r| id_of(r).to_string());
            (rows, next)
        } else {
            (rows, None)
        }
    }

    /// `limit + 1` for over-fetching.
    pub fn fetch(&self) -> i64 {
        self.limit + 1
    }

    /// A cursor that matches everything when none was given.
    pub fn before_or_max(&self) -> Uuid {
        self.before.unwrap_or(Uuid::max())
    }
}
