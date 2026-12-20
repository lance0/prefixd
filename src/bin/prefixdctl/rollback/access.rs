//! Access and sequence comparison.
//!
//! Read-only: explicit projections keep secret material out of blockers,
//! counts, errors and logs, and no sequence value is consumed.

use std::collections::{BTreeMap, BTreeSet};

use argon2::{Algorithm, Params, PasswordHash, Version};
use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

use super::{Error, Report, Result};

const OPERATOR_IDENTITY_CHANGED: &str = "operator identity or role changed";
const UNSUPPORTED_VERIFIER: &str = "unsupported local password verifier";
const NO_LOCAL_ADMIN: &str = "rollback would leave no usable local Admin";
const TOKEN_IDENTITY_CHANGED: &str = "token identity changed";
const DIRECTORY_IDENTITY_DIFFERS: &str = "directory identity or cutoff differs";
const SEQUENCE_LAYOUT: &str = "sequence layout unsupported or exhausted";
const VISIBILITY_OWNERSHIP: &str =
    "rollback requires complete database visibility and target sequence ownership";

#[derive(sqlx::FromRow)]
struct OperatorRow {
    operator_id: Uuid,
    username: String,
    role: String,
    password_hash: String,
}

#[derive(sqlx::FromRow)]
struct TokenRow {
    token_id: Uuid,
    name: String,
    scope: String,
    source: Option<String>,
    pop: Option<String>,
    expires_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct IdentityRow {
    identity_id: Uuid,
    issuer: String,
    subject: String,
    deleted_at: Option<DateTime<Utc>>,
    sign_in_cutoff: i64,
}

#[derive(sqlx::FromRow)]
struct SequenceCatalog {
    relname: String,
    relkind: String,
    is_bigint: bool,
    increment: Option<i64>,
    min: Option<i64>,
    max: Option<i64>,
    cache: Option<i64>,
    cycle: Option<bool>,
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

fn count_usize(value: i64) -> Result<usize> {
    usize::try_from(value).map_err(|_| Error("rollback database operation failed"))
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
        "SELECT token_id, name, scope, source, pop, expires_at, revoked_at \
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
           AND c.relname IN ('scrubber_admission_revision', 'oidc_sign_in_order')",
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

pub(super) async fn compare(
    s: &mut PgConnection,
    t: &mut PgConnection,
    out: &mut Report,
) -> Result<()> {
    // Source first, then target.
    let s_operators = load_operators(s).await?;
    let s_tokens = load_tokens(s).await?;
    let s_identities = load_identities(s).await?;
    let s_scrubber_max = sqlx::query_scalar::<_, i64>(
        "SELECT COALESCE(MAX(admission_revision), 0) FROM public.scrubber_diversions",
    )
    .fetch_one(&mut *s)
    .await?;
    let s_login_max = sqlx::query_scalar::<_, i64>(
        "SELECT COALESCE(MAX(start_order), 0) FROM public.oidc_logins",
    )
    .fetch_one(&mut *s)
    .await?;
    let s_sequences = read_sequences(s).await?;

    let t_operators = load_operators(t).await?;
    let t_tokens = load_tokens(t).await?;
    let t_identities = load_identities(t).await?;
    let t_scrubber_max = sqlx::query_scalar::<_, i64>(
        "SELECT COALESCE(MAX(admission_revision), 0) FROM public.scrubber_diversions",
    )
    .fetch_one(&mut *t)
    .await?;
    let (t_logins, t_login_max) = sqlx::query_as::<_, (i64, i64)>(
        "SELECT COUNT(*), COALESCE(MAX(start_order), 0) FROM public.oidc_logins",
    )
    .fetch_one(&mut *t)
    .await?;
    let t_sequences = read_sequences(t).await?;
    let t_preferences = sqlx::query_scalar::<_, Uuid>(
        "SELECT operator_id FROM public.notification_preferences ORDER BY operator_id",
    )
    .fetch_all(&mut *t)
    .await?;
    let t_grants = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM public.oidc_grants")
        .fetch_one(&mut *t)
        .await?;
    let t_sessions = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM tower_sessions.session")
        .fetch_one(&mut *t)
        .await?;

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
    for (id, source) in &s_operators {
        let Some(target) = t_operators.get(id) else {
            continue;
        };
        let mut usable = true;
        if source.username != target.username || source.role != target.role {
            out.block(OPERATOR_IDENTITY_CHANGED, Some(*id));
            usable = false;
        }
        let verifier_ok = supported_verifier(&source.password_hash);
        if !verifier_ok {
            out.block(UNSUPPORTED_VERIFIER, Some(*id));
            usable = false;
        } else if source.password_hash != target.password_hash {
            operators_password_updated += 1;
        }
        if usable && source.role == "admin" {
            admins_surviving += 1;
        }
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
    for (id, target) in &t_tokens {
        match s_tokens.get(id) {
            None => {
                if target.revoked_at.is_none() {
                    tokens_revoked += 1;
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
                if target.revoked_at.is_none() && source.revoked_at.is_some() {
                    tokens_revoked += 1;
                }
            }
        }
    }

    // Directory identities: no identity or cutoff regression; tombstone on a
    // source deletion or raised cutoff; retain existing target tombstones.
    let mut oidc_identities_tombstoned = 0usize;
    let mut oidc_cutoffs_raised = 0usize;
    let mut affected_directories = BTreeSet::new();
    for (id, target) in &t_identities {
        let Some(source) = s_identities.get(id) else {
            out.block(DIRECTORY_IDENTITY_DIFFERS, Some(*id));
            continue;
        };
        if source.issuer != target.issuer
            || source.subject != target.subject
            || source.sign_in_cutoff < target.sign_in_cutoff
        {
            out.block(DIRECTORY_IDENTITY_DIFFERS, Some(*id));
            continue;
        }
        let cutoff_raised = source.sign_in_cutoff > target.sign_in_cutoff;
        if cutoff_raised {
            oidc_cutoffs_raised += 1;
        }
        let tombstoned =
            source.deleted_at.is_some() || target.deleted_at.is_some() || cutoff_raised;
        if tombstoned {
            affected_directories.insert(*id);
            if target.deleted_at.is_none() {
                oidc_identities_tombstoned += 1;
            }
        }
    }

    let notification_preferences_deleted = t_preferences
        .iter()
        .filter(|id| removed_locals.contains(id) || affected_directories.contains(id))
        .count();
    let oidc_grants_deleted = count_usize(t_grants)?;
    let oidc_logins_deleted = count_usize(t_logins)?;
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
    }

    Ok(())
}
