-- $1 POP, $2 inclusive start, $3 exclusive end, $4 name, $5 now,
-- $6 current observing names and their policy hashes.
WITH current_books AS (
    SELECT key AS name, value AS playbook_hash FROM jsonb_each_text($6)
), records AS NOT MATERIALIZED (
    SELECT * FROM observed_rules
    WHERE pop = $1 AND observed_at >= $2 AND observed_at < $3
      AND ($4::text IS NULL OR playbook = $4)
), versions AS (
    -- Check current policies against every version, not just the first page.
    SELECT playbook_hash, max(sequence) AS newest FROM records GROUP BY playbook_hash
), grouped AS (
    -- Group once by policy. Sorting the whole window separately by event,
    -- outcome and scope spills three wide sorts to disk at the retention cap.
    SELECT playbook_hash, max(sequence) AS newest,
           min(observed_at) AS first_observed_at, max(observed_at) AS last_observed_at,
           array_agg(ROW(event_id, CASE WHEN result = 'would_apply' THEN event_outcome END)) AS decisions,
           array_agg(code) FILTER (WHERE result IN ('refused', 'not_evaluated') AND code IS NOT NULL) AS codes,
           -- A hold alone never ends a rule. A backwards clock makes an empty range.
           array_agg(ROW(scope_hash, tstzrange(observed_at,
               greatest(observed_at, least(effective_expires_at, $3, $5,
                   CASE WHEN unban_reported_at IS NOT NULL THEN
                       greatest(unban_reported_at, effective_unban_hold_until) END))
           ))) FILTER (WHERE result = 'would_apply' AND effect = 'create') AS spans,
           jsonb_build_object(
               'would_apply', count(*) FILTER (WHERE result = 'would_apply'),
               'refused', count(*) FILTER (WHERE result = 'refused'),
               'awaiting_corroboration', count(*) FILTER (WHERE result = 'awaiting_corroboration'),
               'not_evaluated', count(*) FILTER (WHERE result = 'not_evaluated')
           ) AS results
    FROM records
    JOIN (SELECT playbook_hash FROM versions ORDER BY newest DESC LIMIT 100) recent USING (playbook_hash)
    GROUP BY playbook_hash
), page AS MATERIALIZED (
    -- Sort only the totals, not the arrays that produced them.
    SELECT v.playbook_hash, v.newest, v.first_observed_at, v.last_observed_at, v.results,
           r.playbook, v.playbook_hash IN (SELECT playbook_hash FROM current_books) AS observing,
           (SELECT count(DISTINCT id) FROM unnest(decisions) AS d(id uuid, outcome text)) AS events,
           coalesce((SELECT jsonb_object_agg(code, n) FROM (
               SELECT code, count(*) AS n FROM unnest(codes) code GROUP BY code
           ) f), '{}') AS refusals,
           coalesce((SELECT jsonb_object_agg(outcome, (SELECT count(DISTINCT id) FROM unnest(ids) id)) FROM (
               SELECT outcome, array_agg(id) AS ids FROM unnest(decisions) AS d(id uuid, outcome text)
               WHERE outcome IS NOT NULL GROUP BY outcome
           ) o), '{}') AS real_outcomes,
           added_rules, coalesce(added_rule_seconds, 0) AS added_rule_seconds
    FROM grouped v
    JOIN observed_rules r ON r.pop = $1 AND r.sequence = v.newest
    CROSS JOIN LATERAL (
        SELECT count(*) AS added_rules,
               extract(epoch FROM sum(upper(span) - lower(span))) AS added_rule_seconds
        FROM (
            SELECT unnest(range_agg(period)) AS span
            FROM unnest(spans) AS t(scope text, period tstzrange) GROUP BY scope
        ) merged
    ) additions
)
SELECT jsonb_build_object(
    'oldest_kept', (SELECT observed_at FROM observed_rules WHERE pop = $1 ORDER BY sequence LIMIT 1),
    'has_more', (SELECT count(*) > 100 FROM versions),
    'playbooks', coalesce((SELECT jsonb_agg(page ORDER BY newest DESC) FROM page), '[]'),
    'observing_without_records', ARRAY(
        SELECT name FROM current_books WHERE ($4 IS NULL OR name = $4)
          AND playbook_hash NOT IN (SELECT playbook_hash FROM versions) ORDER BY name
    )
)
