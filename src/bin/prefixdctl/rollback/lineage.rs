use std::collections::{BTreeMap, BTreeSet};

use prefixd::db::migrate::MIGRATIONS;
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use uuid::Uuid;

use super::{Error, Report, Result, Time};

const PAIR: Error = Error("unsupported rollback schema; expected source 028 and target 027");
const INVALID: Error = Error("invalid rollback data");
type Migration = (i32, String, Time);
type Binding = (String, Uuid, Time);

async fn migrations(db: &mut PgConnection, version: usize) -> Result<Vec<Migration>> {
    let rows: Vec<Migration> = sqlx::query_as(
        "SELECT version,name,applied_at FROM public.schema_migrations ORDER BY version",
    )
    .fetch_all(db)
    .await?;
    if rows.len() != version
        || rows
            .iter()
            .zip(MIGRATIONS)
            .any(|((v, n, _), (expected, name, _))| v != expected || n != name)
    {
        return Err(PAIR);
    }
    Ok(rows)
}

async fn bindings(db: &mut PgConnection) -> Result<Vec<Binding>> {
    let mut rows: Vec<Binding> =
        sqlx::query_as("SELECT pop,target_id,created_at FROM public.speaker_pop_bindings")
            .fetch_all(db)
            .await?;
    // Database collations need not agree across clusters.
    rows.sort_unstable();
    if rows.iter().any(|(pop, _, _)| {
        pop.trim().is_empty() || pop.contains("://") || pop.contains(char::is_control)
    }) {
        return Err(INVALID);
    }
    Ok(rows)
}

async fn targets(db: &mut PgConnection) -> Result<Vec<(Uuid, String, String, String, Time)>> {
    Ok(sqlx::query_as("SELECT target_id,backend,endpoint,routing_namespace,created_at FROM public.speaker_targets ORDER BY target_id").fetch_all(db).await?)
}

async fn safelist(db: &mut PgConnection) -> Result<BTreeMap<String, Option<Time>>> {
    let rows: Vec<(String, Option<Time>)> =
        sqlx::query_as("SELECT prefix,expires_at FROM public.safelist")
            .fetch_all(db)
            .await?;
    Ok(rows.into_iter().collect())
}

// Length-prefix variable-width fields. Use the upgrade's identity, not the
// current time, audit activity, or any mutable rule/account state.
fn identity(history: &[Migration], bindings: &[Binding]) -> String {
    let mut hash = Sha256::new().chain_update(b"prefixd.rollback.v1\0");
    for (version, name, time) in history {
        hash.update(version.to_be_bytes());
        hash.update((name.len() as u64).to_be_bytes());
        hash.update(name.as_bytes());
        hash.update(time.jiff().as_microsecond().to_be_bytes());
    }
    for (pop, id, time) in bindings {
        hash.update((pop.len() as u64).to_be_bytes());
        hash.update(pop.as_bytes());
        hash.update(id.as_bytes());
        hash.update(time.jiff().as_microsecond().to_be_bytes());
    }
    format!("v1:{}", hex::encode(hash.finalize()))
}

pub(super) async fn fingerprint(db: &mut PgConnection) -> Result<String> {
    super::digest(&(targets(db).await?, safelist(db).await?))
}

pub(super) async fn compare(
    s: &mut PgConnection,
    t: &mut PgConnection,
    out: &mut Report,
) -> Result<(BTreeMap<String, Uuid>, String)> {
    let source = migrations(s, 28).await?;
    let target = migrations(t, 27).await?;
    out.source_version = Some(28);
    out.target_version = Some(27);
    out.time("source_028_applied_at", Some(source[27].2));
    if source[..27] != target {
        out.block("migration history differs", None);
    }
    let a = bindings(s).await?;
    let b = bindings(t).await?;
    let speakers = targets(s).await?;
    let restored = targets(t).await?;
    let ids: BTreeSet<_> = speakers.iter().map(|x| x.0).collect();
    if a != b || speakers != restored || a.iter().any(|(_, id, _)| !ids.contains(id)) {
        out.block("speaker bindings differ", None);
    }
    if safelist(s).await? != safelist(t).await? {
        out.block("safelist differs", None);
    }
    let key = identity(&source, &a);
    let map = a.into_iter().map(|(pop, id, _)| (pop, id)).collect();
    Ok((map, key))
}
