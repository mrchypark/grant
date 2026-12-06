WITH source AS (SELECT ? AS subject_prefix), mapped AS (
 SELECT substr(i.external_user_id,length(source.subject_prefix)+1) AS subject_id,i.user_id
 FROM user_identities i CROSS JOIN source
 WHERE i.provider=? AND i.issuer=? AND i.collection_id=?
 AND substr(i.external_user_id,1,length(source.subject_prefix))=source.subject_prefix
 AND length(i.external_user_id)>length(source.subject_prefix)
), eligible AS (
 SELECT DISTINCT i.subject_id,i.user_id
 FROM mapped i JOIN users target ON target.id=i.user_id
 WHERE EXISTS (SELECT 1 FROM users actor WHERE actor.id=? AND actor.active=1)
 AND (?=0 OR EXISTS (
  SELECT 1 FROM organization_memberships actor_membership
  JOIN users actor ON actor.id=actor_membership.user_id AND actor.active=1
  JOIN organizations shared_org ON shared_org.id=actor_membership.organization_id AND shared_org.inactivated_at IS NULL
  JOIN organization_memberships target_membership
    ON target_membership.organization_id=shared_org.id
    AND target_membership.user_id=target.id AND target_membership.status='active'
  WHERE actor_membership.user_id=? AND actor_membership.status='active'
 ))
 AND i.subject_id IN (SELECT value FROM json_each(?))
 AND (?='' OR EXISTS (
  SELECT 1 FROM organization_memberships selected_membership
  JOIN organizations selected_org ON selected_org.id=selected_membership.organization_id
  WHERE selected_membership.user_id=target.id AND selected_membership.organization_id=?
    AND selected_membership.status='active'
 ))
 AND (? IS NULL OR i.subject_id IN (SELECT value FROM json_each(?)))
 ORDER BY i.subject_id LIMIT ?
), targets AS (
 SELECT subject_id,user_id,row_number() OVER (ORDER BY subject_id)-1 AS idx FROM eligible
), edges AS (
 SELECT m.organization_id,t.idx FROM targets t
 JOIN organization_memberships m ON m.user_id=t.user_id AND m.status='active'
 JOIN organizations o ON o.id=m.organization_id
 ORDER BY m.organization_id,t.idx LIMIT ?
), grouped AS (
 SELECT organization_id,json_group_array(idx) AS indices FROM edges GROUP BY organization_id
), payload AS (
SELECT CASE WHEN (SELECT count(*) FROM targets)>? OR (SELECT count(*) FROM edges)>?
 THEN NULL ELSE json_object(
  'subjectIds',json(COALESCE((SELECT json_group_array(subject_id) FROM (SELECT subject_id FROM targets ORDER BY idx)),'[]')),
  'memberships',json(COALESCE((SELECT json_group_object(organization_id,json(indices)) FROM grouped),'{}'))
 ) END AS selection FROM (SELECT 1)
)
SELECT CASE WHEN length(CAST(selection AS BLOB))>? THEN NULL ELSE selection END AS selection FROM payload
