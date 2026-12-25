-- Migration 043: let address lookups run in parallel queries.
--
-- prefixd_victim_inet (migration 023) caught text that is not an address in an
-- EXCEPTION block, which starts a subtransaction. PostgreSQL 16 refuses one
-- anywhere in a parallel query, in the leader too: "cannot start subtransactions
-- during a parallel operation". This body asks pg_input_is_valid (PostgreSQL 16)
-- instead and returns the same value for every text, so the indexes on the
-- function stay valid. No table is locked, read or rewritten.
CREATE OR REPLACE FUNCTION prefixd_victim_inet(victim TEXT) RETURNS inet
LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog AS $$
BEGIN
    RETURN CASE WHEN pg_input_is_valid(victim, 'inet') THEN victim::inet END;
END
$$;
