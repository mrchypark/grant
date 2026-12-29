-- Grant 977c0ec: run on an authorized, consistent UTF-8 SQLite snapshot:
-- sqlite3 -readonly -header -column /path/to/snapshot.db < docs/provider-projection-size.sql
-- Full scan. Includes inactive and empty providers; orphan partitions are
-- flagged separately and excluded from registered_provider_count.
-- Numbers are report-local, not persistent IDs. No names or row data returned.
-- estimated_payload_bytes = JSON plus all other non-null column values,
-- including repeated keys and decimal allow. Excludes framing, escaping,
-- indexes and compression; not a wire limit check or proof of freshness.
WITH sizes AS (
  SELECT partition_id,
         count(*) AS projection_rows,
         sum(ifnull(length(CAST(payload_json AS BLOB)), 0)) AS json_bytes,
         sum(length(CAST(
           partition_id || entry_key || entry_kind ||
           ifnull(organization_id, '') || ifnull(subject_type, '') ||
           ifnull(subject_id, '') || ifnull(application_id, '') ||
           ifnull(action_id, '') || ifnull(resource_type, '') ||
           ifnull(resource_id, '') || CAST(allow AS TEXT) ||
           ifnull(valid_from, '') || ifnull(valid_until, '')
           AS BLOB))) AS other_bytes
  FROM provider_authz_projection
  GROUP BY partition_id
), ids AS (
  SELECT id FROM service_providers
  UNION
  SELECT partition_id FROM sizes
)
SELECT row_number() OVER (ORDER BY ids.id) AS provider_no,
       count(p.id) OVER () AS registered_provider_count,
       CASE WHEN p.id IS NULL THEN 'orphan'
            WHEN p.active = 1 THEN 'active' ELSE 'inactive' END AS status,
       ifnull(s.projection_rows, 0) AS projection_rows,
       ifnull(s.json_bytes, 0) AS json_bytes,
       ifnull(s.json_bytes + s.other_bytes, 0) AS estimated_payload_bytes
FROM ids
LEFT JOIN service_providers AS p ON p.id = ids.id
LEFT JOIN sizes AS s ON s.partition_id = ids.id
ORDER BY provider_no;
