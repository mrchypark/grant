CREATE TABLE delegation_clients (
 id TEXT PRIMARY KEY, issuer TEXT NOT NULL, client_id TEXT NOT NULL,
 organization_id TEXT NOT NULL, application_id TEXT NOT NULL,
 provider_id TEXT NOT NULL, audience TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
 UNIQUE(issuer,client_id,provider_id)
)

CREATE TABLE task_delegations (
 id TEXT PRIMARY KEY, registration_id TEXT NOT NULL, user_id TEXT NOT NULL,
 organization_id TEXT NOT NULL, grant_id TEXT NOT NULL, permissions TEXT NOT NULL,
 expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
)

CREATE INDEX delegation_consent ON task_delegations(grant_id)

CREATE TRIGGER delegation_consent_removed AFTER DELETE ON application_grant_actions
BEGIN
 UPDATE task_delegations SET revoked=1 WHERE grant_id=OLD.application_grant_id;
END

CREATE TRIGGER delegation_app_removed AFTER DELETE ON applications
BEGIN
 UPDATE delegation_clients SET revoked=1 WHERE application_id=OLD.id;
END

CREATE TRIGGER delegation_grant_revoked AFTER UPDATE OF status ON application_grants WHEN NEW.status <> 'active'
BEGIN
 UPDATE task_delegations SET revoked=1 WHERE grant_id=OLD.id;
END
