//! Validate catalog metadata before reading schema-specific data. Names are
//! qualified because the only trusted search path entry is pg_catalog.
use super::{Error, Result};
use sqlx::PgConnection;

const LAYOUT: Error = Error("rollback schema layout differs");
const VISIBILITY: Error =
    Error("rollback requires complete database visibility and target sequence ownership");

struct Table {
    name: &'static str,
    // name:type, ? if nullable, then =default where present. Ordered as in the dump.
    columns: &'static [&'static str],
    constraints: &'static [&'static str],
}
const TABLES: &[Table] = &[
    Table {
        name: "public.schema_migrations",
        columns: &[
            "version:integer",
            "name:text",
            "applied_at:timestamptz=now()",
        ],
        constraints: &["schema_migrations_pkey:PRIMARY KEY (version)"],
    },
    Table {
        name: "public.speaker_targets",
        columns: &[
            "target_id:uuid",
            "backend:text",
            "endpoint:text",
            "routing_namespace:text",
            "created_at:timestamptz=now()",
        ],
        constraints: &[
            "speaker_targets_backend_check:CHECK ((backend = ANY (ARRAY['gobgp'::text, 'rustbgpd'::text, 'mock'::text])))",
            "speaker_targets_backend_endpoint_routing_namespace_key:UNIQUE (backend, endpoint, routing_namespace)",
            "speaker_targets_pkey:PRIMARY KEY (target_id)",
            "speaker_targets_routing_namespace_check:CHECK ((routing_namespace = 'GLOBAL'::text))",
        ],
    },
    Table {
        name: "public.speaker_pop_bindings",
        columns: &["pop:text", "target_id:uuid", "created_at:timestamptz=now()"],
        constraints: &[
            "speaker_pop_bindings_pkey:PRIMARY KEY (pop)",
            "speaker_pop_bindings_target_id_fkey:FOREIGN KEY (target_id) REFERENCES public.speaker_targets(target_id)",
            "speaker_pop_bindings_target_id_key:UNIQUE (target_id)",
        ],
    },
    Table {
        name: "public.safelist",
        columns: &[
            "prefix:text",
            "added_at:timestamptz",
            "added_by:text",
            "reason:text?",
            "expires_at:timestamptz?",
        ],
        constraints: &["safelist_pkey:PRIMARY KEY (prefix)"],
    },
    Table {
        name: "public.events",
        columns: &[
            "event_id:uuid",
            "external_event_id:text?",
            "source:text",
            "event_timestamp:timestamptz",
            "ingested_at:timestamptz",
            "victim_ip:text",
            "vector:text",
            "protocol:integer?",
            "bps:bigint?",
            "pps:bigint?",
            "top_dst_ports_json:text='[]'::text",
            "confidence:real?",
            "schema_version:integer=1",
            "raw_details:jsonb?",
            "action:text='ban'::text",
            "top_src_ports_json:text?",
            "outcome:text?",
            "outcome_reason:text?",
            "outcome_mitigation_ids:uuid[]='{}'::uuid[]",
            "unban_pop:text?",
            "unban_target_ids:uuid[]?",
            "ban_admission_pop:text?",
        ],
        constraints: &["events_pkey:PRIMARY KEY (event_id)"],
    },
    Table {
        name: "public.mitigations",
        columns: &[
            "mitigation_id:uuid",
            "scope_hash:text",
            "pop:text",
            "customer_id:text?",
            "service_id:text?",
            "victim_ip:text",
            "vector:text",
            "schema_version:integer=1",
            "match_json:text",
            "action_type:text",
            "action_params_json:text?",
            "status:text",
            "created_at:timestamptz",
            "updated_at:timestamptz",
            "expires_at:timestamptz",
            "withdrawn_at:timestamptz?",
            "triggering_event_id:uuid",
            "last_event_id:uuid",
            "escalated_from_id:uuid?",
            "reason:text?",
            "rejection_reason:text?",
            "acknowledged_at:timestamptz?",
            "acknowledged_by:text?",
            "signal_group_id:uuid?",
            "origin_mode:text?",
        ],
        constraints: &[
            "mitigations_origin_mode_check:CHECK ((origin_mode = ANY (ARRAY['dry-run'::text, 'enforced'::text])))",
            "mitigations_pkey:PRIMARY KEY (mitigation_id)",
            "mitigations_signal_group_id_fkey:FOREIGN KEY (signal_group_id) REFERENCES public.signal_groups(group_id)",
        ],
    },
    Table {
        name: "public.withdrawal_requests",
        columns: &[
            "operation_id:uuid",
            "mitigation_id:uuid",
            "pop:text",
            "nlri_hash:text",
            "rule_json:text",
            "mitigation_updated_at:timestamptz",
            "terminal_status:text",
            "actor_type:text",
            "actor:text",
            "reason:text",
            "requested_at:timestamptz",
            "completed_at:timestamptz?",
            "speaker_delete_required:boolean=true",
            "target_id:uuid?",
            "rule_kind:text='flowspec'::text",
            "detector_source:text?",
        ],
        constraints: &[
            "withdrawal_requests_actor_type_check:CHECK ((actor_type = ANY (ARRAY['operator'::text, 'detector'::text, 'system'::text])))",
            "withdrawal_requests_mitigation_id_fkey:FOREIGN KEY (mitigation_id) REFERENCES public.mitigations(mitigation_id)",
            "withdrawal_requests_mitigation_id_key:UNIQUE (mitigation_id)",
            "withdrawal_requests_pkey:PRIMARY KEY (operation_id)",
            "withdrawal_requests_rule_kind_check:CHECK ((rule_kind = ANY (ARRAY['flowspec'::text, 'blackhole'::text])))",
            "withdrawal_requests_target_id_fkey:FOREIGN KEY (target_id) REFERENCES public.speaker_targets(target_id)",
            "withdrawal_requests_terminal_status_check:CHECK ((terminal_status = ANY (ARRAY['withdrawn'::text, 'expired'::text])))",
        ],
    },
    Table {
        name: "public.scrubber_diversions",
        columns: &[
            "id:uuid",
            "pop:text",
            "victim:inet",
            "customer_id:text",
            "profile_id:text",
            "profile_revision:text",
            "admission_revision:bigint",
            "status:text",
            "created_at:timestamptz",
            "snapshot_json:text",
        ],
        constraints: &[
            "scrubber_diversions_admission_revision_key:UNIQUE (admission_revision)",
            "scrubber_diversions_pkey:PRIMARY KEY (id)",
            "scrubber_diversions_pop_fkey:FOREIGN KEY (pop) REFERENCES public.speaker_pop_bindings(pop)",
            "scrubber_diversions_status_check:CHECK ((status = ANY (ARRAY['pending'::text, 'active'::text, 'withdrawing'::text, 'withdrawn'::text, 'simulated'::text])))",
        ],
    },
    Table {
        name: "public.operators",
        columns: &[
            "operator_id:uuid=gen_random_uuid()",
            "username:text",
            "password_hash:text",
            "role:text='operator'::text",
            "created_at:timestamptz=now()",
            "created_by:text?",
            "last_login_at:timestamptz?",
        ],
        constraints: &[
            "operators_pkey:PRIMARY KEY (operator_id)",
            "operators_role_known:CHECK ((role = ANY (ARRAY['admin'::text, 'operator'::text, 'viewer'::text])))",
            "operators_username_format:CHECK (((username ~ '^[A-Za-z0-9_-]{1,64}$'::text) AND (lower(username) <> ALL (ARRAY['prefixdctl'::text, 'anonymous'::text, 'mtls-client'::text]))))",
            "operators_username_key:UNIQUE (username)",
        ],
    },
    Table {
        name: "public.notification_preferences",
        columns: &[
            "operator_id:uuid",
            "muted_events:text[]='{}'::text[]",
            "quiet_hours_start:smallint?",
            "quiet_hours_end:smallint?",
            "updated_at:timestamptz=now()",
        ],
        constraints: &["notification_preferences_pkey:PRIMARY KEY (operator_id)"],
    },
    Table {
        name: "public.api_tokens",
        columns: &[
            "token_id:uuid=gen_random_uuid()",
            "name:text",
            "token_hash:bytea",
            "scope:text",
            "source:text?",
            "pop:text?",
            "created_at:timestamptz=now()",
            "created_by:text",
            "expires_at:timestamptz?",
            "last_used_at:timestamptz?",
            "revoked_at:timestamptz?",
            "revoked_by:text?",
        ],
        constraints: &[
            "api_tokens_check:CHECK (((scope = 'ingest'::text) = (source IS NOT NULL)))",
            "api_tokens_name_check:CHECK ((name ~ '^[a-z0-9][a-z0-9-]{0,57}$'::text))",
            "api_tokens_name_key:UNIQUE (name)",
            "api_tokens_pkey:PRIMARY KEY (token_id)",
            "api_tokens_scope_check:CHECK ((scope = ANY (ARRAY['ingest'::text, 'operator'::text, 'admin'::text])))",
            "api_tokens_source_check:CHECK ((source ~ '^[a-z0-9][a-z0-9_-]{0,63}$'::text))",
            "api_tokens_token_hash_check:CHECK ((octet_length(token_hash) = 32))",
            "api_tokens_token_hash_key:UNIQUE (token_hash)",
        ],
    },
    Table {
        name: "public.oidc_identities",
        columns: &[
            "identity_id:uuid=gen_random_uuid()",
            "issuer:text",
            "subject:text",
            "display_name:text?",
            "created_at:timestamptz=now()",
            "last_login_at:timestamptz=now()",
            "deleted_at:timestamptz?",
            "sign_in_cutoff:bigint=0",
        ],
        constraints: &[
            "oidc_identities_display_name_check:CHECK (((char_length(display_name) >= 1) AND (char_length(display_name) <= 128)))",
            "oidc_identities_issuer_check:CHECK (((octet_length(issuer) >= 1) AND (octet_length(issuer) <= 1024)))",
            "oidc_identities_issuer_subject_key:UNIQUE (issuer, subject)",
            "oidc_identities_pkey:PRIMARY KEY (identity_id)",
            "oidc_identities_sign_in_cutoff_check:CHECK ((sign_in_cutoff >= 0))",
            "oidc_identities_subject_check:CHECK (((octet_length(subject) >= 1) AND (octet_length(subject) <= 1024)))",
        ],
    },
    Table {
        name: "public.oidc_logins",
        columns: &[
            "state_hash:bytea",
            "browser_hash:bytea",
            "config_hash:bytea",
            "nonce:text",
            "pkce_verifier:text",
            "start_order:bigint=nextval('public.oidc_sign_in_order'::regclass)",
            "expires_at:timestamptz",
        ],
        constraints: &[
            "oidc_logins_browser_hash_check:CHECK ((octet_length(browser_hash) = 32))",
            "oidc_logins_config_hash_check:CHECK ((octet_length(config_hash) = 32))",
            "oidc_logins_pkey:PRIMARY KEY (state_hash)",
            "oidc_logins_state_hash_check:CHECK ((octet_length(state_hash) = 32))",
        ],
    },
    Table {
        name: "public.oidc_grants",
        columns: &[
            "grant_id:uuid=gen_random_uuid()",
            "identity_id:uuid",
            "role:text",
            "config_hash:bytea",
            "created_at:timestamptz=now()",
            "expires_at:timestamptz",
        ],
        constraints: &[
            "oidc_grants_check:CHECK (((expires_at > created_at) AND (expires_at <= (created_at + '24:00:00'::interval))))",
            "oidc_grants_config_hash_check:CHECK ((octet_length(config_hash) = 32))",
            "oidc_grants_identity_id_fkey:FOREIGN KEY (identity_id) REFERENCES public.oidc_identities(identity_id)",
            "oidc_grants_pkey:PRIMARY KEY (grant_id)",
            "oidc_grants_role_check:CHECK ((role = ANY (ARRAY['viewer'::text, 'operator'::text, 'admin'::text])))",
        ],
    },
    Table {
        name: "tower_sessions.session",
        columns: &["id:text", "data:bytea", "expiry_date:timestamptz"],
        constraints: &["session_pkey:PRIMARY KEY (id)"],
    },
    Table {
        name: "public.audit_log",
        columns: &[
            "audit_id:uuid",
            "timestamp:timestamptz",
            "schema_version:integer=1",
            "actor_type:text",
            "actor_id:text?",
            "action:text",
            "target_type:text?",
            "target_id:text?",
            "details_json:text",
        ],
        constraints: &["audit_log_pkey:PRIMARY KEY (audit_id)"],
    },
];
const HOLD: &[&str] = &[
    "unban_hold_until:timestamptz?",
    "deferred_unban_operation_id:uuid?",
    "deferred_unban_event_id:uuid?",
    "deferred_unban_source:text?",
    "deferred_unban_actor_type:text?",
    "deferred_unban_actor:text?",
    "deferred_unban_reason:text?",
    "deferred_unban_at:timestamptz?",
];
const HOLD_CHECK: &str = "mitigations_deferred_unban_all_or_none:CHECK ((((deferred_unban_operation_id IS NULL) AND (deferred_unban_event_id IS NULL) AND (deferred_unban_source IS NULL) AND (deferred_unban_actor_type IS NULL) AND (deferred_unban_actor IS NULL) AND (deferred_unban_reason IS NULL) AND (deferred_unban_at IS NULL)) OR ((deferred_unban_operation_id IS NOT NULL) AND (deferred_unban_event_id IS NOT NULL) AND (deferred_unban_source IS NOT NULL) AND (deferred_unban_actor_type IS NOT NULL) AND (deferred_unban_actor IS NOT NULL) AND (deferred_unban_reason IS NOT NULL) AND (deferred_unban_at IS NOT NULL))))";

// 028 leaves these tables untouched. Require them by name even when both
// restores are incomplete, then compare their definitions, not their data.
const UNCHANGED: &[&str] = &[
    "public.config_snapshots",
    "public.corroborating_signals",
    "public.flowspec_announcements",
    "public.signal_group_events",
    "public.signal_groups",
];

#[derive(sqlx::FromRow, PartialEq, Eq)]
struct Layout {
    name: String,
    ordinary: bool,
    visible: bool,
    writable: bool,
    columns: Vec<String>,
    constraints: Vec<String>,
    triggers: Vec<String>,
    indexes: Vec<String>,
}

// Read definitions, never the expressions' results. Include constraint-backed
// indexes in validity checks and compare standalone unique keys separately.
const CATALOG: &str = r#"
SELECT names.name,
       c.relkind='r' AND c.relpersistence='p' AND NOT c.relispartition
         AND NOT c.relhasrules
         AND NOT EXISTS (SELECT FROM pg_trigger WHERE tgrelid=c.oid AND NOT tgisinternal AND tgqual IS NOT NULL)
         AND NOT EXISTS (SELECT FROM pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
         AND NOT EXISTS (SELECT FROM pg_index WHERE indrelid=c.oid AND indisunique
                         AND NOT (indisvalid AND indisready AND indislive AND indimmediate))
         AND NOT EXISTS (SELECT FROM pg_constraint WHERE conrelid=c.oid
                         AND (condeferrable OR condeferred OR NOT convalidated)) AS ordinary,
       NOT c.relrowsecurity AND NOT c.relforcerowsecurity
         AND NOT EXISTS (SELECT FROM pg_policy WHERE polrelid=c.oid)
         AND has_schema_privilege(c.relnamespace,'USAGE') AND has_table_privilege(c.oid,'SELECT') AS visible,
       CASE c.relname
         WHEN 'audit_log' THEN has_table_privilege(c.oid,'INSERT')
         WHEN 'operators' THEN has_table_privilege(c.oid,'UPDATE') AND has_table_privilege(c.oid,'DELETE')
         WHEN 'mitigations' THEN has_table_privilege(c.oid,'UPDATE')
         WHEN 'api_tokens' THEN has_table_privilege(c.oid,'UPDATE')
         WHEN 'oidc_identities' THEN has_table_privilege(c.oid,'UPDATE')
         ELSE c.relname NOT IN ('notification_preferences','oidc_grants','oidc_logins','session')
              OR has_table_privilege(c.oid,'DELETE') END AS writable,
       ARRAY(SELECT a.attname::text || ':' || replace(format_type(a.atttypid,a.atttypmod),'timestamp with time zone','timestamptz')
                    || CASE WHEN a.attnotnull THEN '' ELSE '?' END
                    || coalesce('=' || pg_get_expr(d.adbin,d.adrelid),'')
                    || a.attgenerated::text || a.attidentity::text
             FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum
             WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped ORDER BY a.attnum) AS columns,
       ARRAY(SELECT conname::text || ':' || pg_get_constraintdef(oid)
             FROM pg_constraint WHERE conrelid=c.oid AND contype IN ('p','u','c','f')
             ORDER BY conname COLLATE "C") AS constraints,
       ARRAY(SELECT t.tgname::text || ':' || t.tgfoid::regproc::text || ':' || t.tgtype::text || ':' || t.tgenabled::text || ':' || t.tgattr::text
             FROM pg_trigger t WHERE t.tgrelid=c.oid AND NOT t.tgisinternal) AS triggers,
       ARRAY(SELECT pg_get_indexdef(i.indexrelid) FROM pg_index i
             WHERE i.indrelid=c.oid AND (i.indisunique OR names.position > $2) AND NOT EXISTS (
                SELECT FROM pg_constraint k WHERE k.conindid=i.indexrelid
                AND k.conrelid=i.indrelid AND k.contype IN ('p','u'))
             ORDER BY pg_get_indexdef(i.indexrelid) COLLATE "C") AS indexes
FROM unnest($1::text[]) WITH ORDINALITY AS names(name,position)
JOIN pg_class c ON c.oid=to_regclass(names.name) ORDER BY names.position
"#;

impl Table {
    fn matches(&self, actual: &Layout, source: bool) -> bool {
        let extra: &[&str] = match (self.name, source) {
            ("public.events", true) => &["unban_deferred_ids:uuid[]?"],
            ("public.mitigations", true) => HOLD,
            _ => &[],
        };
        let triggers: &[&str] = match self.name {
            "public.speaker_targets" => {
                &["speaker_target_identity_immutable:public.preserve_speaker_target_identity:19:O:"]
            }
            "public.withdrawal_requests" => {
                &["withdrawal_target_immutable:public.preserve_withdrawal_target:19:O:14"]
            }
            _ => &[],
        };
        let indexes: &[&str] = match self.name {
            "public.events" => &[
                "CREATE UNIQUE INDEX events_source_external_ban_key ON public.events USING btree (source, external_event_id) WHERE (action = 'ban'::text)",
            ],
            "public.mitigations" => &[
                "CREATE UNIQUE INDEX idx_mitigations_active_scope ON public.mitigations USING btree (scope_hash, pop) WHERE (status = ANY (ARRAY['active'::text, 'escalated'::text]))",
            ],
            "public.scrubber_diversions" => &[
                "CREATE UNIQUE INDEX scrubber_diversions_live_victim ON public.scrubber_diversions USING btree (pop, victim) WHERE (status = ANY (ARRAY['pending'::text, 'active'::text, 'withdrawing'::text]))",
            ],
            _ => &[],
        };
        let check = (source && self.name == "public.mitigations").then_some(HOLD_CHECK);
        actual.ordinary
            && actual.name == self.name
            && actual.triggers == triggers
            && actual.indexes == indexes
            && self
                .columns
                .iter()
                .chain(extra)
                .copied()
                .eq(actual.columns.iter().map(String::as_str))
            && check
                .into_iter()
                .chain(self.constraints.iter().copied())
                .eq(actual.constraints.iter().map(String::as_str))
    }
}

async fn inspect(db: &mut PgConnection, names: &[&str], source: bool) -> Result<Vec<Layout>> {
    let mut layouts: Vec<Layout> = sqlx::query_as(CATALOG)
        .bind(names)
        .bind(TABLES.len() as i64)
        .fetch_all(db)
        .await?;
    if layouts.len() != names.len() {
        return Err(LAYOUT);
    }
    if layouts
        .iter()
        .any(|a| !a.visible || (!source && !a.writable))
    {
        return Err(VISIBILITY);
    }
    for (spec, actual) in TABLES.iter().zip(layouts.drain(..TABLES.len())) {
        if !spec.matches(&actual, source) {
            if spec.name == "public.events" && spec.matches(&actual, !source) {
                return Err(Error(
                    "unsupported rollback schema; expected source 028 and target 027",
                ));
            }
            return Err(LAYOUT);
        }
    }
    if layouts
        .iter()
        .any(|a| !a.ordinary || !a.triggers.is_empty())
    {
        return Err(LAYOUT);
    }
    Ok(layouts)
}

pub(super) async fn validate(s: &mut PgConnection, t: &mut PgConnection) -> Result<()> {
    let names: Vec<_> = TABLES
        .iter()
        .map(|table| table.name)
        .chain(UNCHANGED.iter().copied())
        .collect();
    if inspect(s, &names, true).await? != inspect(t, &names, false).await? {
        return Err(LAYOUT);
    }
    Ok(())
}
