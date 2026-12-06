CREATE TABLE authenticated_user_action_policies (
 provider_id TEXT NOT NULL REFERENCES service_providers(id) ON DELETE CASCADE,
 action_id TEXT NOT NULL REFERENCES actions(id) ON DELETE CASCADE,
 resource_type TEXT NOT NULL,
 selection_mode TEXT NOT NULL CHECK (selection_mode IN ('static','full')),
 state TEXT NOT NULL CHECK (state IN ('active','disabled')),
 updated_at TEXT NOT NULL,
 updated_by TEXT NOT NULL,
 PRIMARY KEY (provider_id,action_id,resource_type,selection_mode)
);
