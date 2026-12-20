//! Access and sequence comparison, apply, repeat and read-only verification.
//!
//! Explicit projections keep secret material out of blockers, counts, errors,
//! fingerprints and logs. The plan carries verifiers only in short-lived
//! memory for guarded updates and in-memory postcondition checks.

use std::collections::{BTreeMap, BTreeSet};

use argon2::{Algorithm, Params, PasswordHash, Version};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgConnection;
use uuid::Uuid;

use super::{Error, Report, Result, Time};

const OPERATOR_IDENTITY_CHANGED: &str = "operator identity or role changed";
const UNSUPPORTED_VERIFIER: &str = "unsupported local password verifier";
const NO_LOCAL_ADMIN: &str = "rollback would leave no usable local Admin";
const TOKEN_IDENTITY_CHANGED: &str = "token identity changed";
const DIRECTORY_IDENTITY_DIFFERS: &str = "directory identity or cutoff differs";
const SEQUENCE_LAYOUT: &str = "sequence layout unsupported or exhausted";
const VISIBILITY_OWNERSHIP: &str =
    "rollback requires complete database visibility and target sequence ownership";
const OPERATION_FAILED: Error = Error("rollback database operation failed");

#[derive(sqlx::FromRow, PartialEq, Eq, Serialize)]
struct OperatorRow {
    operator_id: Uuid,
    username: String,
    role: String,
    #[serde(skip)]
    password_hash: String,
}

#[derive(sqlx::FromRow, PartialEq, Eq, Serialize)]
struct TokenRow {
    token_id: Uuid,
    name: String,
    scope: String,
    source: Option<String>,
    pop: Option<String>,
    expires_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    revoked_by: Option<String>,
}

#[derive(sqlx::FromRow, PartialEq, Eq, Serialize)]
struct IdentityRow {
    identity_id: Uuid,
    issuer: String,
    subject: String,
    deleted_at: Option<DateTime<Utc>>,
    sign_in_cutoff: i64,
}

#[derive(sqlx::FromRow, PartialEq, Eq, Serialize)]
struct SequenceCatalog {
    relname: String,
    relkind: String,
    is_bigint: bool,
    increment: Option<i64>,
    min: Option<i64>,
    max: Option<i64>,
    cache: Option<i64>,
    cycle: Option<bool>,
    #[serde(skip)]
    owned: bool,
}

impl SequenceCatalog {
    fn supported(&self) -> bool {
        self.relkind == "S"
            && self.is_bigint
            && self.increment == Some(1)
            && self.cache == Some(1)
            && self.cycle == Some(false)
            && self.min == Some(1)
            && self.max.is_some()
    }
}

struct SequenceSide {
    catalog: Vec<SequenceCatalog>,
    state: BTreeMap<&'static str, (i64, bool)>,
}

#[derive(Clone, Copy)]
enum SequenceKind {
    Scrubber,
    Oidc,
}

impl SequenceKind {
    const ALL: [Self; 2] = [Self::Scrubber, Self::Oidc];

    const fn name(self) -> &'static str {
        match self {
            Self::Scrubber => "scrubber_admission_revision",
            Self::Oidc => "oidc_sign_in_order",
        }
    }

    async fn state(self, db: &mut PgConnection) -> Result<(i64, bool)> {
        let sql = match self {
            Self::Scrubber => {
                "SELECT last_value, is_called FROM public.scrubber_admission_revision"
            }
            Self::Oidc => "SELECT last_value, is_called FROM public.oidc_sign_in_order",
        };
        let state = sqlx::query_as::<_, (i64, bool)>(sql)
            .fetch_one(&mut *db)
            .await?;
        Ok(state)
    }
}

fn count_u64(value: i64) -> Result<u64> {
    u64::try_from(value).map_err(|_| OPERATION_FAILED)
}

fn count_usize(value: i64) -> Result<usize> {
    usize::try_from(count_u64(value)?).map_err(|_| OPERATION_FAILED)
}

async fn load_operators(db: &mut PgConnection) -> Result<BTreeMap<Uuid, OperatorRow>> {
    let rows = sqlx::query_as::<_, OperatorRow>(
        "SELECT operator_id, username, role, password_hash \
         FROM public.operators ORDER BY operator_id",
    )
    .fetch_all(&mut *db)
    .await?;
    Ok(rows.into_iter().map(|row| (row.operator_id, row)).collect())
}

async fn load_tokens(db: &mut PgConnection) -> Result<BTreeMap<Uuid, TokenRow>> {
    let rows = sqlx::query_as::<_, TokenRow>(
        "SELECT token_id, name, scope, source, pop, expires_at, revoked_at, revoked_by \
         FROM public.api_tokens ORDER BY token_id",
    )
    .fetch_all(&mut *db)
    .await?;
    Ok(rows.into_iter().map(|row| (row.token_id, row)).collect())
}

async fn load_identities(db: &mut PgConnection) -> Result<BTreeMap<Uuid, IdentityRow>> {
    let rows = sqlx::query_as::<_, IdentityRow>(
        "SELECT identity_id, issuer, subject, deleted_at, sign_in_cutoff \
         FROM public.oidc_identities ORDER BY identity_id",
    )
    .fetch_all(&mut *db)
    .await?;
    Ok(rows.into_iter().map(|row| (row.identity_id, row)).collect())
}

async fn load_preferences(db: &mut PgConnection) -> Result<Vec<Uuid>> {
    sqlx::query_scalar::<_, Uuid>(
        "SELECT operator_id FROM public.notification_preferences ORDER BY operator_id",
    )
    .fetch_all(&mut *db)
    .await
    .map_err(Error::from)
}

async fn scrubber_max(db: &mut PgConnection) -> Result<i64> {
    sqlx::query_scalar::<_, i64>(
        "SELECT COALESCE(MAX(admission_revision), 0) FROM public.scrubber_diversions",
    )
    .fetch_one(&mut *db)
    .await
    .map_err(Error::from)
}

async fn login_stats(db: &mut PgConnection) -> Result<(i64, i64)> {
    sqlx::query_as::<_, (i64, i64)>(
        "SELECT COUNT(*), COALESCE(MAX(start_order), 0) FROM public.oidc_logins",
    )
    .fetch_one(&mut *db)
    .await
    .map_err(Error::from)
}

async fn count_grants(db: &mut PgConnection) -> Result<i64> {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM public.oidc_grants")
        .fetch_one(&mut *db)
        .await
        .map_err(Error::from)
}

async fn count_sessions(db: &mut PgConnection) -> Result<i64> {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM tower_sessions.session")
        .fetch_one(&mut *db)
        .await
        .map_err(Error::from)
}

async fn sequence_catalog(db: &mut PgConnection) -> Result<Vec<SequenceCatalog>> {
    let rows = sqlx::query_as::<_, SequenceCatalog>(
        "SELECT c.relname::text AS relname, c.relkind::text AS relkind, \
                COALESCE(s.seqtypid::pg_catalog.regtype = 'pg_catalog.int8'::pg_catalog.regtype, false) AS is_bigint, \
                s.seqincrement AS increment, s.seqmin AS min, s.seqmax AS max, \
                s.seqcache AS cache, s.seqcycle AS cycle, \
                pg_catalog.pg_has_role(current_user, c.relowner, 'USAGE') AS owned \
         FROM pg_catalog.pg_class c \
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         LEFT JOIN pg_catalog.pg_sequence s ON s.seqrelid = c.oid \
         WHERE n.nspname = 'public' \
           AND c.relname IN ('scrubber_admission_revision', 'oidc_sign_in_order') \
         ORDER BY c.relname",
    )
    .fetch_all(&mut *db)
    .await?;
    Ok(rows)
}

async fn read_sequences(db: &mut PgConnection) -> Result<SequenceSide> {
    let catalog = sequence_catalog(db).await?;
    let mut state = BTreeMap::new();
    for kind in SequenceKind::ALL {
        if catalog.iter().any(|sequence| {
            sequence.relname == kind.name() && sequence.relkind == "S" && sequence.is_bigint
        }) {
            state.insert(kind.name(), kind.state(db).await?);
        }
    }
    Ok(SequenceSide { catalog, state })
}

/// Complete verifier accepted by the supported release: Argon2id, version 19,
/// explicit m=19456,t=2,p=1 (no omitted defaults or extra parameters), a
/// 16-byte salt and a 32-byte output.
fn supported_verifier(encoded: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(encoded) else {
        return false;
    };
    if parsed.algorithm.as_str() != Algorithm::Argon2id.as_str()
        || parsed.version != Some(u32::from(Version::V0x13))
    {
        return false;
    }
    let Some(salt) = parsed.salt.as_ref() else {
        return false;
    };
    let salt: &[u8] = salt.as_ref();
    if salt.len() != 16 {
        return false;
    }
    let Some(hash) = parsed.hash.as_ref() else {
        return false;
    };
    if hash.len() != Params::DEFAULT_OUTPUT_LEN {
        return false;
    }
    if parsed.params.iter().count() != 3
        || parsed.params.get_decimal("m") != Some(Params::DEFAULT_M_COST)
        || parsed.params.get_decimal("t") != Some(Params::DEFAULT_T_COST)
        || parsed.params.get_decimal("p") != Some(Params::DEFAULT_P_COST)
    {
        return false;
    }
    let Ok(params) = Params::try_from(&parsed) else {
        return false;
    };
    params.output_len() == Some(Params::DEFAULT_OUTPUT_LEN)
        && params.keyid().is_empty()
        && params.data().is_empty()
}

#[derive(sqlx::FromRow, Serialize)]
struct OperatorIdentityRow {
    operator_id: Uuid,
    username: String,
    role: String,
}

fn digest_access(
    operators: &impl Serialize,
    tokens: &BTreeMap<Uuid, TokenRow>,
    identities: &BTreeMap<Uuid, IdentityRow>,
    preferences: Option<&[Uuid]>,
    grants: Option<i64>,
    logins: (i64, i64),
    sessions: Option<i64>,
) -> Result<String> {
    super::digest(&(
        operators,
        tokens,
        identities,
        preferences,
        grants,
        logins,
        sessions,
    ))
}

async fn access_digest(db: &mut PgConnection, source: bool) -> Result<String> {
    // Nonsecret projection only: never select password verifiers or token
    // hashes while computing a digest.
    let rows = sqlx::query_as::<_, OperatorIdentityRow>(
        "SELECT operator_id, username, role FROM public.operators ORDER BY operator_id",
    )
    .fetch_all(&mut *db)
    .await?;
    let operators: BTreeMap<Uuid, OperatorIdentityRow> =
        rows.into_iter().map(|row| (row.operator_id, row)).collect();
    let tokens = load_tokens(db).await?;
    let identities = load_identities(db).await?;
    let logins = login_stats(db).await?;
    let preferences = if source {
        None
    } else {
        Some(load_preferences(db).await?)
    };
    let grants = if source {
        None
    } else {
        Some(count_grants(db).await?)
    };
    let sessions = if source {
        None
    } else {
        Some(count_sessions(db).await?)
    };
    digest_access(
        &operators,
        &tokens,
        &identities,
        preferences.as_deref(),
        grants,
        logins,
        sessions,
    )
}

pub(super) async fn fingerprint(db: &mut PgConnection, source: bool) -> Result<String> {
    let access = access_digest(db, source).await?;
    let scrubber_max = scrubber_max(db).await?;
    let side = read_sequences(db).await?;
    super::digest(&(access, scrubber_max, side.catalog, side.state))
}

/// Digest of target access state excluding sequence positions, for read-only
/// verification after legitimate sequence progress.
pub(super) async fn stable(db: &mut PgConnection) -> Result<String> {
    access_digest(db, false).await
}

struct PasswordUpdate {
    id: Uuid,
    old_hash: String,
}

struct IdentityUpdate {
    id: Uuid,
    old_deleted_at: Option<Time>,
    old_cutoff: i64,
    new_deleted_at: Option<Time>,
    new_cutoff: i64,
}

pub(super) struct Plan {
    removed_locals: BTreeSet<Uuid>,
    password_updates: Vec<PasswordUpdate>,
    expected_operators: BTreeMap<Uuid, OperatorRow>,
    deleted_preferences: BTreeSet<Uuid>,
    expected_preferences: BTreeSet<Uuid>,
    token_revocations: BTreeMap<Uuid, Time>,
    expected_tokens: BTreeMap<Uuid, TokenRow>,
    identity_updates: Vec<IdentityUpdate>,
    expected_identities: BTreeMap<Uuid, IdentityRow>,
    purge_grants: u64,
    purge_logins: u64,
    purge_sessions: u64,
    floors: BTreeMap<&'static str, i64>,
}

fn same_id_set(returned: Vec<Uuid>, expected: impl Iterator<Item = Uuid>) -> bool {
    let expected: BTreeSet<Uuid> = expected.collect();
    let returned: BTreeSet<Uuid> = returned.into_iter().collect();
    returned == expected
}

impl Plan {
    pub(super) async fn apply(&self, t: &mut PgConnection) -> Result<()> {
        let purged = sqlx::query("DELETE FROM tower_sessions.session")
            .execute(&mut *t)
            .await?
            .rows_affected();
        if purged != self.purge_sessions {
            return Err(super::DIFFER);
        }
        let purged = sqlx::query("DELETE FROM public.oidc_grants")
            .execute(&mut *t)
            .await?
            .rows_affected();
        if purged != self.purge_grants {
            return Err(super::DIFFER);
        }
        let purged = sqlx::query("DELETE FROM public.oidc_logins")
            .execute(&mut *t)
            .await?
            .rows_affected();
        if purged != self.purge_logins {
            return Err(super::DIFFER);
        }

        if !self.token_revocations.is_empty() {
            let ids: Vec<Uuid> = self.token_revocations.keys().copied().collect();
            let times: Vec<Time> = self.token_revocations.values().copied().collect();
            let returned = sqlx::query_scalar::<_, Uuid>(
                "UPDATE public.api_tokens AS a \
                 SET revoked_at = staged.revoked_at, revoked_by = 'prefixdctl' \
                 FROM UNNEST($1::uuid[], $2::timestamptz[]) AS staged(token_id, revoked_at) \
                 WHERE a.token_id = staged.token_id AND a.revoked_at IS NULL \
                 RETURNING a.token_id",
            )
            .bind(&ids)
            .bind(&times)
            .fetch_all(&mut *t)
            .await?;
            if !same_id_set(returned, self.token_revocations.keys().copied()) {
                return Err(super::DIFFER);
            }
        }

        for update in &self.password_updates {
            let expected = self
                .expected_operators
                .get(&update.id)
                .ok_or(super::DIFFER)?;
            let returned = sqlx::query_scalar::<_, Uuid>(
                "UPDATE public.operators \
                 SET password_hash = $3 \
                 WHERE operator_id = $1 AND password_hash = $2 \
                 RETURNING operator_id",
            )
            .bind(update.id)
            .bind(&update.old_hash)
            .bind(&expected.password_hash)
            .fetch_optional(&mut *t)
            .await?;
            if returned != Some(update.id) {
                return Err(super::DIFFER);
            }
        }

        if !self.deleted_preferences.is_empty() {
            let ids: Vec<Uuid> = self.deleted_preferences.iter().copied().collect();
            let returned = sqlx::query_scalar::<_, Uuid>(
                "DELETE FROM public.notification_preferences AS p \
                 USING UNNEST($1::uuid[]) AS staged(operator_id) \
                 WHERE p.operator_id = staged.operator_id \
                 RETURNING p.operator_id",
            )
            .bind(&ids)
            .fetch_all(&mut *t)
            .await?;
            if !same_id_set(returned, self.deleted_preferences.iter().copied()) {
                return Err(super::DIFFER);
            }
        }

        if !self.removed_locals.is_empty() {
            let ids: Vec<Uuid> = self.removed_locals.iter().copied().collect();
            let returned = sqlx::query_scalar::<_, Uuid>(
                "DELETE FROM public.operators AS o \
                 USING UNNEST($1::uuid[]) AS staged(operator_id) \
                 WHERE o.operator_id = staged.operator_id \
                 RETURNING o.operator_id",
            )
            .bind(&ids)
            .fetch_all(&mut *t)
            .await?;
            if !same_id_set(returned, self.removed_locals.iter().copied()) {
                return Err(super::DIFFER);
            }
        }

        for update in &self.identity_updates {
            let returned = sqlx::query_scalar::<_, Uuid>(
                "UPDATE public.oidc_identities \
                 SET deleted_at = $2, sign_in_cutoff = $3 \
                 WHERE identity_id = $1 \
                   AND deleted_at IS NOT DISTINCT FROM $4 \
                   AND sign_in_cutoff = $5 \
                 RETURNING identity_id",
            )
            .bind(update.id)
            .bind(update.new_deleted_at)
            .bind(update.new_cutoff)
            .bind(update.old_deleted_at)
            .bind(update.old_cutoff)
            .fetch_optional(&mut *t)
            .await?;
            if returned != Some(update.id) {
                return Err(super::DIFFER);
            }
        }

        for kind in SequenceKind::ALL {
            let floor = *self.floors.get(kind.name()).ok_or(super::DIFFER)?;
            if floor <= 0 {
                return Err(super::DIFFER);
            }
            // Fixed qualified identifiers and a checked decimal literal only.
            let sql = match kind {
                SequenceKind::Scrubber => format!(
                    "ALTER SEQUENCE public.scrubber_admission_revision RESTART WITH {floor}"
                ),
                SequenceKind::Oidc => {
                    format!("ALTER SEQUENCE public.oidc_sign_in_order RESTART WITH {floor}")
                }
            };
            sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                .execute(&mut *t)
                .await?;
        }
        Ok(())
    }

    pub(super) async fn check(&self, t: &mut PgConnection) -> Result<()> {
        let operators = load_operators(t).await?;
        if operators.len() != self.expected_operators.len()
            || operators
                .iter()
                .any(|(id, row)| self.expected_operators.get(id) != Some(row))
        {
            return Err(super::DIFFER);
        }
        if operators
            .values()
            .filter(|row| row.role == "admin" && supported_verifier(&row.password_hash))
            .count()
            == 0
        {
            return Err(super::DIFFER);
        }

        let tokens = load_tokens(t).await?;
        if tokens.len() != self.expected_tokens.len()
            || tokens
                .iter()
                .any(|(id, row)| self.expected_tokens.get(id) != Some(row))
        {
            return Err(super::DIFFER);
        }

        let identities = load_identities(t).await?;
        if identities.len() != self.expected_identities.len()
            || identities
                .iter()
                .any(|(id, row)| self.expected_identities.get(id) != Some(row))
        {
            return Err(super::DIFFER);
        }

        let preferences: BTreeSet<Uuid> = load_preferences(t).await?.into_iter().collect();
        if preferences != self.expected_preferences {
            return Err(super::DIFFER);
        }
        if count_grants(t).await? != 0
            || login_stats(t).await?.0 != 0
            || count_sessions(t).await? != 0
        {
            return Err(super::DIFFER);
        }

        let sequences = read_sequences(t).await?;
        for kind in SequenceKind::ALL {
            let floor = *self.floors.get(kind.name()).ok_or(super::DIFFER)?;
            let Some(catalog) = sequences
                .catalog
                .iter()
                .find(|sequence| sequence.relname == kind.name())
            else {
                return Err(super::DIFFER);
            };
            if !catalog.supported() || !catalog.owned {
                return Err(super::DIFFER);
            }
            if sequences.state.get(kind.name()) != Some(&(floor, false)) {
                return Err(super::DIFFER);
            }
        }
        Ok(())
    }
}

pub(super) async fn compare(
    s: &mut PgConnection,
    t: &mut PgConnection,
    transaction: Time,
    out: &mut Report,
) -> Result<Plan> {
    let LoadedAccess {
        mut s_operators,
        s_tokens,
        s_identities,
        s_sequences,
        s_scrubber_max,
        s_login_max,
        t_operators,
        mut t_tokens,
        mut t_identities,
        t_sequences,
        t_scrubber_max,
        t_login_count,
        t_login_max,
        t_preferences,
        t_grants,
        t_sessions,
    } = load_access(s, t).await?;
    let t_preferences: BTreeSet<_> = t_preferences.into_iter().collect();

    // Local operators: strict UUID identity. T-only rows are deleted even when
    // a username was reused; source-only rows are never created.
    let removed_locals: BTreeSet<Uuid> = t_operators
        .keys()
        .filter(|id| !s_operators.contains_key(*id))
        .copied()
        .collect();
    let operators_deleted = removed_locals.len();
    let operators_source_only = s_operators
        .keys()
        .filter(|id| !t_operators.contains_key(*id))
        .count();
    let mut operators_password_updated = 0usize;
    let mut admins_surviving = 0usize;
    let mut password_updates = Vec::new();
    let mut expected_operators = BTreeMap::new();
    for (id, target) in t_operators {
        let Some(source) = s_operators.remove(&id) else {
            continue;
        };
        let mut usable = true;
        if source.username != target.username || source.role != target.role {
            out.block(OPERATOR_IDENTITY_CHANGED, Some(id));
            usable = false;
        }
        let supported = supported_verifier(&source.password_hash);
        if !supported {
            out.block(UNSUPPORTED_VERIFIER, Some(id));
            usable = false;
        }
        let changed = supported && source.password_hash != target.password_hash;
        if changed {
            operators_password_updated += 1;
            password_updates.push(PasswordUpdate {
                id,
                old_hash: target.password_hash,
            });
        }
        if usable && source.role == "admin" {
            admins_surviving += 1;
        }
        expected_operators.insert(id, source);
    }
    if admins_surviving == 0 {
        out.block(NO_LOCAL_ADMIN, None);
    }

    // Tokens: never un-revoke and never import source-only tokens.
    let tokens_source_only = s_tokens
        .keys()
        .filter(|id| !t_tokens.contains_key(*id))
        .count();
    let mut tokens_revoked = 0usize;
    let mut token_revocations = BTreeMap::new();
    for (id, target) in &mut t_tokens {
        match s_tokens.get(id) {
            None => {
                if target.revoked_at.is_none() {
                    tokens_revoked += 1;
                    token_revocations.insert(*id, transaction);
                    target.revoked_at = Some(transaction);
                    target.revoked_by = Some("prefixdctl".to_owned());
                }
            }
            Some(source) => {
                if source.name != target.name
                    || source.scope != target.scope
                    || source.source != target.source
                    || source.pop != target.pop
                    || source.expires_at != target.expires_at
                {
                    out.block(TOKEN_IDENTITY_CHANGED, Some(*id));
                }
                if target.revoked_at.is_none()
                    && let Some(revoked_at) = source.revoked_at
                {
                    tokens_revoked += 1;
                    token_revocations.insert(*id, revoked_at);
                    target.revoked_at = Some(revoked_at);
                    target.revoked_by = Some("prefixdctl".to_owned());
                }
            }
        }
    }

    // Directory identities: no identity or cutoff regression; tombstone on a
    // source deletion or raised cutoff; retain existing target tombstones.
    let mut oidc_identities_tombstoned = 0usize;
    let mut oidc_cutoffs_raised = 0usize;
    let mut affected_directories = BTreeSet::new();
    let mut identity_updates = Vec::new();
    for (id, target) in &mut t_identities {
        if let Some(source) = s_identities.get(id) {
            if source.issuer != target.issuer
                || source.subject != target.subject
                || source.sign_in_cutoff < target.sign_in_cutoff
            {
                out.block(DIRECTORY_IDENTITY_DIFFERS, Some(*id));
            } else {
                let cutoff_raised = source.sign_in_cutoff > target.sign_in_cutoff;
                if cutoff_raised {
                    oidc_cutoffs_raised += 1;
                }
                let tombstoned =
                    source.deleted_at.is_some() || target.deleted_at.is_some() || cutoff_raised;
                let new_deleted_at = if source.deleted_at.is_some() {
                    source.deleted_at
                } else if target.deleted_at.is_some() {
                    target.deleted_at
                } else if cutoff_raised {
                    Some(transaction)
                } else {
                    None
                };
                let new_cutoff = target.sign_in_cutoff.max(source.sign_in_cutoff);
                if tombstoned {
                    affected_directories.insert(*id);
                    if target.deleted_at.is_none() {
                        oidc_identities_tombstoned += 1;
                    }
                }
                if target.deleted_at != new_deleted_at || target.sign_in_cutoff != new_cutoff {
                    identity_updates.push(IdentityUpdate {
                        id: *id,
                        old_deleted_at: target.deleted_at,
                        old_cutoff: target.sign_in_cutoff,
                        new_deleted_at,
                        new_cutoff,
                    });
                    target.deleted_at = new_deleted_at;
                    target.sign_in_cutoff = new_cutoff;
                }
            }
        } else {
            out.block(DIRECTORY_IDENTITY_DIFFERS, Some(*id));
        }
    }

    let deleted_preferences: BTreeSet<Uuid> = t_preferences
        .iter()
        .filter(|id| removed_locals.contains(id) || affected_directories.contains(id))
        .copied()
        .collect();
    let expected_preferences: BTreeSet<Uuid> = t_preferences
        .difference(&deleted_preferences)
        .copied()
        .collect();
    let notification_preferences_deleted = deleted_preferences.len();
    let oidc_grants_deleted = count_usize(t_grants)?;
    let oidc_logins_deleted = count_usize(t_login_count)?;
    let sessions_deleted = count_usize(t_sessions)?;

    out.count("operators_deleted", operators_deleted);
    out.count("operators_source_only", operators_source_only);
    out.count("operators_password_updated", operators_password_updated);
    out.count("admins_surviving", admins_surviving);
    out.count(
        "notification_preferences_deleted",
        notification_preferences_deleted,
    );
    out.count("tokens_revoked", tokens_revoked);
    out.count("tokens_source_only", tokens_source_only);
    out.count("oidc_identities_tombstoned", oidc_identities_tombstoned);
    out.count("oidc_cutoffs_raised", oidc_cutoffs_raised);
    out.count("oidc_grants_deleted", oidc_grants_deleted);
    out.count("oidc_logins_deleted", oidc_logins_deleted);
    out.count("sessions_deleted", sessions_deleted);

    // H = max(both sequence values, both row maxima, 0), even when uncalled.
    let s_cutoff_max = s_identities
        .values()
        .map(|identity| identity.sign_in_cutoff)
        .max()
        .unwrap_or(0);
    let t_cutoff_max = t_identities
        .values()
        .map(|identity| identity.sign_in_cutoff)
        .max()
        .unwrap_or(0);
    let mut floors = BTreeMap::new();
    for kind in SequenceKind::ALL {
        let source_sequence = s_sequences
            .catalog
            .iter()
            .find(|sequence| sequence.relname == kind.name());
        let target_sequence = t_sequences
            .catalog
            .iter()
            .find(|sequence| sequence.relname == kind.name());
        if let Some(target) = target_sequence
            && target.relkind == "S"
            && !target.owned
        {
            out.block(VISIBILITY_OWNERSHIP, None);
        }
        let Some(target_sequence) = target_sequence.filter(|s| s.supported()) else {
            out.block(SEQUENCE_LAYOUT, None);
            continue;
        };
        if !source_sequence.is_some_and(SequenceCatalog::supported) {
            out.block(SEQUENCE_LAYOUT, None);
            continue;
        }
        let (Some(&source_state), Some(&target_state)) = (
            s_sequences.state.get(kind.name()),
            t_sequences.state.get(kind.name()),
        ) else {
            out.block(SEQUENCE_LAYOUT, None);
            continue;
        };
        let row_max = match kind {
            SequenceKind::Scrubber => s_scrubber_max.max(t_scrubber_max),
            SequenceKind::Oidc => s_cutoff_max
                .max(t_cutoff_max)
                .max(s_login_max)
                .max(t_login_max),
        };
        let Some(next) = source_state
            .0
            .max(target_state.0)
            .max(row_max)
            .max(0)
            .checked_add(1)
        else {
            out.block(SEQUENCE_LAYOUT, None);
            continue;
        };
        let in_range = target_sequence
            .min
            .zip(target_sequence.max)
            .is_some_and(|(min, max)| next >= min && next <= max);
        if !in_range {
            out.block(SEQUENCE_LAYOUT, None);
            continue;
        }
        out.floor(kind.name(), next);
        floors.insert(kind.name(), next);
    }

    Ok(Plan {
        removed_locals,
        password_updates,
        expected_operators,
        deleted_preferences,
        expected_preferences,
        token_revocations,
        expected_tokens: t_tokens,
        identity_updates,
        expected_identities: t_identities,
        purge_grants: count_u64(t_grants)?,
        purge_logins: count_u64(t_login_count)?,
        purge_sessions: count_u64(t_sessions)?,
        floors,
    })
}

struct LoadedAccess {
    s_operators: BTreeMap<Uuid, OperatorRow>,
    s_tokens: BTreeMap<Uuid, TokenRow>,
    s_identities: BTreeMap<Uuid, IdentityRow>,
    s_sequences: SequenceSide,
    s_scrubber_max: i64,
    s_login_max: i64,
    t_operators: BTreeMap<Uuid, OperatorRow>,
    t_tokens: BTreeMap<Uuid, TokenRow>,
    t_identities: BTreeMap<Uuid, IdentityRow>,
    t_preferences: Vec<Uuid>,
    t_sequences: SequenceSide,
    t_scrubber_max: i64,
    t_login_count: i64,
    t_login_max: i64,
    t_grants: i64,
    t_sessions: i64,
}

async fn load_access(s: &mut PgConnection, t: &mut PgConnection) -> Result<LoadedAccess> {
    let s_operators = load_operators(s).await?;
    let s_tokens = load_tokens(s).await?;
    let s_identities = load_identities(s).await?;
    let s_sequences = read_sequences(s).await?;
    let s_scrubber_max = scrubber_max(s).await?;
    let (_, s_login_max) = login_stats(s).await?;

    let t_operators = load_operators(t).await?;
    let t_tokens = load_tokens(t).await?;
    let t_identities = load_identities(t).await?;
    let t_preferences = load_preferences(t).await?;
    let t_sequences = read_sequences(t).await?;
    let t_scrubber_max = scrubber_max(t).await?;
    let (t_login_count, t_login_max) = login_stats(t).await?;
    let t_grants = count_grants(t).await?;
    let t_sessions = count_sessions(t).await?;
    Ok(LoadedAccess {
        s_operators,
        s_tokens,
        s_identities,
        s_sequences,
        s_scrubber_max,
        s_login_max,
        t_operators,
        t_tokens,
        t_identities,
        t_preferences,
        t_sequences,
        t_scrubber_max,
        t_login_count,
        t_login_max,
        t_grants,
        t_sessions,
    })
}

fn target_usable_admins(operators: &BTreeMap<Uuid, OperatorRow>) -> usize {
    operators
        .values()
        .filter(|row| row.role == "admin" && supported_verifier(&row.password_hash))
        .count()
}

fn check_postconditions(
    state: &LoadedAccess,
    details: &super::receipt::Details,
    out: &mut Report,
    error: Error,
    strict_sequences: bool,
) -> Result<bool> {
    let mut global = false;

    for (id, target) in &state.t_operators {
        match state.s_operators.get(id) {
            None => out.block(error.0, Some(*id)),
            Some(source) => {
                if source.username != target.username
                    || source.role != target.role
                    || target.password_hash != source.password_hash
                    || !supported_verifier(&target.password_hash)
                {
                    out.block(error.0, Some(*id));
                }
            }
        }
    }
    let usable_admins = target_usable_admins(&state.t_operators);
    if usable_admins == 0 {
        global = true;
    }

    for (id, target) in &state.t_tokens {
        match state.s_tokens.get(id) {
            None => {
                if target.revoked_at.is_none() {
                    out.block(error.0, Some(*id));
                }
            }
            Some(source) => {
                if source.name != target.name
                    || source.scope != target.scope
                    || source.source != target.source
                    || source.pop != target.pop
                    || source.expires_at != target.expires_at
                    || (source.revoked_at.is_some() && target.revoked_at.is_none())
                {
                    out.block(error.0, Some(*id));
                }
            }
        }
    }

    for (id, target) in &state.t_identities {
        match state.s_identities.get(id) {
            None => out.block(error.0, Some(*id)),
            Some(source) => {
                if source.issuer != target.issuer
                    || source.subject != target.subject
                    || target.sign_in_cutoff != source.sign_in_cutoff
                    || (source.deleted_at.is_some() && target.deleted_at != source.deleted_at)
                {
                    out.block(error.0, Some(*id));
                }
            }
        }
    }

    let tombstoned: BTreeSet<Uuid> = state
        .t_identities
        .values()
        .filter(|identity| identity.deleted_at.is_some())
        .map(|identity| identity.identity_id)
        .collect();
    for preference in &state.t_preferences {
        if tombstoned.contains(preference) {
            out.block(error.0, Some(*preference));
        }
    }

    if state.t_grants != 0 || state.t_login_count != 0 || state.t_sessions != 0 {
        global = true;
    }

    let operators_source_only = state
        .s_operators
        .keys()
        .filter(|id| !state.t_operators.contains_key(*id))
        .count();
    let tokens_source_only = state
        .s_tokens
        .keys()
        .filter(|id| !state.t_tokens.contains_key(*id))
        .count();
    for (key, expected) in [
        ("admins_surviving", usable_admins),
        ("operators_source_only", operators_source_only),
        ("tokens_source_only", tokens_source_only),
    ] {
        if details.counts.get(key) != Some(&(expected as u64)) {
            global = true;
        }
    }

    let target_access = digest_access(
        &state.t_operators,
        &state.t_tokens,
        &state.t_identities,
        Some(state.t_preferences.as_slice()),
        Some(state.t_grants),
        (state.t_login_count, state.t_login_max),
        Some(state.t_sessions),
    )?;
    if target_access != details.access_after {
        global = true;
    }

    let s_cutoff_max = state
        .s_identities
        .values()
        .map(|identity| identity.sign_in_cutoff)
        .max()
        .unwrap_or(0);
    let t_cutoff_max = state
        .t_identities
        .values()
        .map(|identity| identity.sign_in_cutoff)
        .max()
        .unwrap_or(0);
    for kind in SequenceKind::ALL {
        let Some(&floor) = details.sequence_floors.get(kind.name()) else {
            global = true;
            continue;
        };
        if floor < 2 {
            global = true;
            continue;
        }
        let Some(target_catalog) = state
            .t_sequences
            .catalog
            .iter()
            .find(|sequence| sequence.relname == kind.name())
        else {
            global = true;
            continue;
        };
        if !target_catalog.supported() || (strict_sequences && !target_catalog.owned) {
            global = true;
            continue;
        }
        let Some(&(last, called)) = state.t_sequences.state.get(kind.name()) else {
            global = true;
            continue;
        };
        let Some(max) = target_catalog.max else {
            global = true;
            continue;
        };
        if floor > max {
            global = true;
            continue;
        }
        if strict_sequences {
            if (last, called) != (floor, false) {
                global = true;
            }
        } else {
            let next = if called {
                last.checked_add(1)
            } else {
                Some(last)
            };
            if next.is_none_or(|next| next < floor || next > max) {
                global = true;
            }
        }
        let source_ok = state
            .s_sequences
            .catalog
            .iter()
            .find(|sequence| sequence.relname == kind.name())
            .is_some_and(SequenceCatalog::supported)
            && state
                .s_sequences
                .state
                .get(kind.name())
                .is_some_and(|sequence| sequence.0 < floor);
        let rows_ok = match kind {
            SequenceKind::Scrubber => state.s_scrubber_max < floor && state.t_scrubber_max < floor,
            SequenceKind::Oidc => {
                state.s_login_max < floor
                    && state.t_login_max < floor
                    && s_cutoff_max < floor
                    && t_cutoff_max < floor
            }
        };
        if !source_ok || !rows_ok {
            global = true;
        }
    }
    Ok(global)
}

pub(super) async fn repeat(
    s: &mut PgConnection,
    t: &mut PgConnection,
    details: &super::receipt::Details,
    out: &mut Report,
) -> Result<()> {
    let state = load_access(s, t).await?;
    if check_postconditions(&state, details, out, super::DRIFT, true)? {
        return Err(super::DRIFT);
    }
    // Per-ID blockers are reported in the report and stop success.
    Ok(())
}

pub(super) async fn verify(
    s: &mut PgConnection,
    t: &mut PgConnection,
    details: &super::receipt::Details,
    out: &mut Report,
) -> Result<()> {
    let state = load_access(s, t).await?;
    let global = check_postconditions(&state, details, out, super::FAILED, false)?;
    out.count("operators_surviving", state.t_operators.len());
    out.count("admins_surviving", target_usable_admins(&state.t_operators));
    out.count("tokens_surviving", state.t_tokens.len());
    out.count(
        "oidc_identities_tombstoned",
        state
            .t_identities
            .values()
            .filter(|identity| identity.deleted_at.is_some())
            .count(),
    );
    out.count("sessions_remaining", count_usize(state.t_sessions)?);
    out.count("oidc_grants_remaining", count_usize(state.t_grants)?);
    out.count("oidc_logins_remaining", count_usize(state.t_login_count)?);
    if global {
        return Err(super::FAILED);
    }
    Ok(())
}
