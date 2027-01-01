# Database Schema

이 문서는 immutable V1/V2 DDL과 V4~V16 forward migration을 합친 현재 실제 스키마를 설명한다.

## 프로젝트 경계

현재 repo의 프로젝트 경계는 `grant`다. `grant`는 조직, 법인 식별, 조직 내부 권한, 조직 간 권한 근거, application consent, service-provider action catalog, authz 판정을 가진다.

공동인증서를 받아 발전소 데이터를 수집/저장하는 `cert-data` 경계는 이 repo에서 제거한다.

## 핵심 원칙

- `organization`이 테넌트 겸 권한 평가의 기본 단위다.
- `organization.id`와 `business_no`는 다른 값이다. 법인 식별은 `parties`와 `organization_party_links`로 분리한다.
- 로그인 주체(`users`, `user_identities`)는 identity/authz 보안 경계라 동적 object로 내리지 않는다.
- 공동인증서 credential, 저장 인증서, gateway challenge, crawl task token은 `cert-data` 경계라 이 repo에서 제거한다.
- 권한 원본은 `role_bindings`다. plant/asset 전개 cache였던 `effective_*` 테이블은 cert-data 분리와 함께 제거한다.
- `service_providers`가 compos 같은 외부 서비스와 grant 자체의 action catalog 경계를 선언한다.
- Rhiza의 SQLite materializer 위에서 애플리케이션이 무결성과 권한 전개를 관리하며, 필요한 관계에는 물리 FK를 사용한다.

### Rhiza 저장 형식 호환성

Rhiza 버전은 [go.mod](../go.mod)에 고정되어 있으며 latticedb-go는 v0.17.2를 사용한다. Rhiza v0.19.0 이후 SQL 실행 정책은 이전 SQL 이력, materialization, checkpoint를 거부하며 기존 배포를 새 cluster ID·peer identity·object-store prefix·data directory로 논리 마이그레이션해야 한다. 이는 조건부 전환 요건이며 배포나 마이그레이션이 완료됐다는 뜻은 아니다. 테이블 정의와 Grant canonical schema에는 변경이 없다. rolling upgrade, 혼합 버전 peer, 활성화 뒤 downgrade, 기존 SQL 이력/checkpoint 복사는 지원하지 않는다. 운영 전환 전에는 원본 WAL을 보존하는 승인된 영속 디스크 전략이나 외부 fencing을 갖춘 Rhiza Operator 복구 전략이 필요하다. 현재 `emptyDir`의 동일 voter 교체는 `ErrVoterStateLost`로 실패한다. 구체적인 전환 요건은 [backup-restore.md](backup-restore.md)를 따른다.

### 1차 단순 배포 기준

현재 배포 바이너리는 coarse authorization만 수행한다. 판정 key는 검증된 사용자/조직, application context, action, `provider_id`, `resource_type`, `resource_id`의 exact tuple이며 Grant는 schema key, JSON pointer, field set, mask를 입력받거나 반환하지 않는다. Exposure read V1은 이 기존 key를 `provider_id=exposure`, `action_id=exposure.read`, `resource_type=exposureId`, `resource_id=resourceId`로 사용한다. `artifactDigest`는 exact 71 ASCII byte `sha256:<64 lowercase hex>` literal만 받고 normalize 없이 byte-for-byte echo한다. `exposureVersion`과 `artifactDigest`는 새 DB key나 policy row가 아니라 short-lived decision에 exact echo하는 replay binding이다. 따라서 permission은 같은 exposure의 published version에 이어지고, Exposure가 business read 전에 tuple/binding/expiry를 검증한다. 외부 resource의 version이나 digest는 Grant DB의 `created_at`/`updated_at`에서 만들 수 없으므로 Grant는 Compos를 조회하거나 `resourceVersion`을 만들지 않는다.

fresh schema seed는 `grant` provider와 Grant 자체 action만 만든다. `exposure` provider/action, application action/trust 또는 consent, role/action, exact exposure/resource binding은 자동 seed하지 않는다. 운영자가 기존 admin/org API와 application provisioning 절차로 이 state를 명시적으로 만들기 전에는 Exposure read가 deny되는 것이 정상적인 fail-closed 상태다. 이 provisioning은 새 table이나 migration을 요구하지 않는다.

필드 권한용 테이블(`role_action_field_views`, `field_view_policy_audit_outbox`)은 Migration v13에서 `DROP TABLE`로 제거되었고, `actions.visibility_granting` 컬럼도 Migration v14에서 `DROP COLUMN`으로 제거되었다. 시작 시 migration 전 `coarsePreflight`는 아직 `actions.visibility_granting` 컬럼이 존재하는 구버전 DB에서 0이 아닌 값이 있거나, 기존 DB에 아직 남아 있는 `role_action_field_views`, `field_view_policy_audit_outbox`, field audit delivery/mask catalog/activation 테이블에 row가 하나라도 있으면 자동 삭제하거나 비활성화하지 않고 시작을 실패한다. 테이블·컬럼이 없거나 비어 있는 것만 coarse 배포와 호환된다.

## Grant 테이블

초기 DDL에 남아 있는 `patch_data_authority_imports`와 `patch_data_authority_import_entities`는 폐기된 테이블이다. 후속 마이그레이션이 두 테이블을 삭제하므로 현재 스키마에는 포함되지 않는다.

[마이그레이션 순서](../internal/grant/store_schema.go)에 따르면 V1의 32개 테이블 중 V8에서 2개, V13에서 4개를 제거한다. V3의 `grant_restore_activation`도 V13에서 제거한다. V9의 gRPC 카탈로그 2개, V10의 `delegation_clients`와 `task_delegations`, V11의 `provider_authz_projection`을 더하면 V16 기준 활성 테이블은 31개다.

### `users`

사용자 기본 프로필. 로그인 주체의 내부 ID, 이메일 스냅샷, 표시 이름, 활성 여부를 저장한다. `users.active`는 Grant의 로컬 kill switch다. identity 동기화(`POST /api/v1/me/ensure`)는 검증된 OIDC 클레임(JWT 또는 선택적 `GRANT_JWT_USERINFO_URL` `/userinfo` 응답의 `name`/`preferred_username`/`given_name`+`family_name` 및 `email_verified=true`인 `email`)이 존재할 때만 활성 사용자의 `display_name`/`email` 및 `user_identities` 스냅샷을 백필·갱신하며, `users.active`·멤버십·권한은 변경하지 않는다. `GET /api/v1/orgs/{organizationId}/members`는 `organization_memberships`와 `users`를 조인해 구성원의 `displayName`/`email`을 함께 반환한다. master 관리자 API만 `users.active`를 변경한다. 비활성 사용자는 인증 및 모든 권한 판정에서 거부된다.

### `user_identities`

외부 인증 공급자와 내부 사용자 매핑. unique key는 `(provider, issuer, collection_id, external_user_id)`다. 현재 런타임은 단일 `Authorization: Bearer <JWT>` + JWKS 모드(`provider=jwks`)를 사용하며, V4 `CHECK` 제약(`provider NOT IN ('pocketbase', 'goauthy') AND issuer = '' AND collection_id = ''`)을 유지하기 위해 `user_identities.issuer`와 `collection_id`는 빈 문자열(`''`)로 저장하고 `iss`/`aud` 검증은 JWKS 검증 단계(`GRANT_JWT_ISSUER`, `GRANT_JWT_AUDIENCE`)에서 수행한다. V4 `CHECK` 제약 자체는 기존 이력 호환을 위해 보존되어 있다. 같은 raw ID가 다른 namespace에 있어도 별도 사용자이며 이메일로 자동 연결하지 않는다. 정상 소속·권한의 권위는 Grant local row다.

### `auth_identity_cache` *(Migration v13에서 폐기)*

과거 외부 토큰 introspection 캐시 테이블이었으며, 현재 런타임은 인메모리 `JWKSVerifier` 캐시만 사용하므로 Migration v13에서 `DROP TABLE`로 제거되었다.

### `organizations`

테넌트와 권한 평가의 기본 단위. 내부 canonical key는 `id`다. 과거 미사용 컬럼 `business_no`는 Migration v14에서 제거되었으며, 법인 사업자등록번호는 `parties`와 `organization_party_links`로 관리한다.

### `parties`, `organization_party_links`

법인/사업자 식별자 원장(`parties`, `business_no` UNIQUE, `organization.id`와 분리)과 조직-법인 연결(`organization_party_links`, 같은 조직의 같은 `relation_type`은 1개만 허용)을 관리한다.
- 법인 원장 CRUD: `GET/POST /api/v1/admin/parties`, `GET/PATCH /api/v1/admin/parties/{partyId}` (`master` 플랫폼 관리 전용, 활성 조직에 연결된 법인은 비활성화 불가).
- 조직별 법인 연결 관리: 쓰기는 `PUT/DELETE /api/v1/admin/orgs/{organizationId}/party-links/{relationType}` (`master` 플랫폼 관리 전용, `relationType`: `legal`, `billing`, `contract`, `owner`), 조회는 `GET /api/v1/orgs/{organizationId}/party-links` (`user`, `organization.profile.read`).
- `GET /api/v1/orgs`, `GET /api/v1/orgs/{organizationId}`, `PATCH /api/v1/orgs/{organizationId}`는 `relation_type='legal'` 연결의 `party_id`를 `Organization.partyId`로 노출한다.

### `organization_memberships`

사용자와 조직의 소속 관계. `(organization_id, user_id)`는 unique다. 활성 `membership_role='owner'`인 row와 active user/org가 조합된 집합이 canonical owner다. owner는 여러 명일 수 있으며 별도 owner role binding은 ownership source가 아니다. owner 변경은 ETag 기반 snapshot과 last-active-owner 가드를 같은 transaction에서 확인한다.

### `organization_hierarchy_edges` *(Migration v13에서 폐기)*

구 `patch_data_authority_imports` 적재용 조직 계층 스냅샷 테이블이었으며, Migration v13에서 `auth_identity_cache`, `grant_restore_activation`, `role_action_field_views`, `field_view_policy_audit_outbox`와 함께 `DROP TABLE`로 제거되었다.

### `groups`, `group_memberships`

조직 내부 권한 그룹과 membership 연결. `group_memberships.organization_membership_id`는 같은 조직의 active membership만 연결할 수 있다. 조회도 group과 membership의 조직이 같은 row만 반환한다. 그룹 삭제는 `subject_organization_id` 값과 관계없이 해당 group id를 참조하는 group-subject `role_bindings`가 하나라도 있으면 거부되고, 참조가 없을 때 membership과 그룹을 한 트랜잭션에서 삭제한다. 시작 시 missing reference 또는 cross-organization membership/group binding을 발견하면 자동 삭제하지 않고 schema validation을 실패시킨다. 권한 전개 입력이라 grant 경계에 남긴다.

### `service_providers`

grant가 권한 판정 대상으로 인정하는 서비스 제공자 catalog. 기본 provider는 `grant`이며, compos 같은 first-party 서비스도 이 테이블에 등록한 뒤 action manifest를 넣는다.

### `provider_http_capability_sets`, `provider_http_capability_active`

PEP가 provider-native HTTP 요청을 권한 tuple로 고정할 때 사용하는 불변 HTTP capability catalog다. `provider_http_capability_sets`의 `(provider_id, generation)`은 1부터 연속 증가하며 canonical JSON과 digest를 보존한다. 같은 provider/digest를 다른 generation으로 재사용할 수 없고, 같은 generation의 byte-identical 재시도만 idempotent하다. capability는 canonical JSON에 한 번만 저장하며 enabled 상태도 불변 manifest 일부다. 최종 transaction은 저장된 JSON의 배열 형태, 항목 수, 필수 값, version/enabled/access mode 및 capability/version 중복을 검증한다. entry를 바꾸거나 끄려면 새 generation을 stage해야 한다.

`provider_http_capability_active`는 유일한 publication pointer다. stage된 최대 generation을 자동으로 읽지 않으며, CAS activation/rollback이 가리킨 generation만 catalog fetch와 decision에 사용한다. `provider_http_capability_activations`는 pointer 이동을 append-only sequence와 전역 unique `activation_receipt_id`로 기록하며, `GET /api/v1/admin/providers/{providerId}/http-capability-activations` (`master` 키 또는 플랫폼 관리 Bearer `grant-management.admin.catalog.activations.read`, 최신 `activation_sequence DESC` 순, `limit` 최대 200건 및 `beforeSequence` 커서 페이지네이션 지원)로 감사 이력을 조회할 수 있다. activation 응답은 transaction 밖의 `MAX(sequence)`를 읽지 않고, 같은 transaction에서 삽입한 receipt ID로 자신의 sequence를 다시 읽으므로 뒤따른 activation과 혼동되지 않는다. rollback도 기존 generation row를 수정하지 않고 pointer만 이전 retained generation으로 이동한다. `application_consent_assertions`는 provider/action, generation CAS, active PEP 조건을 transaction 내부에서 fail closed시키는 임시 CHECK row이고 성공 시 비워진다.

Grant는 capability에 provider origin을 저장하지 않는다. catalog에는 exact method, closed path template, access mode, action/resource tuple, bounded extractor와 닫힌 query/request/response policy DTO만 저장한다. Phase A path는 resource extractor가 명시적으로 모델링한 변수 하나만 허용하며 collection 같은 추가 변수는 거부한다. 실제 origin과 transport는 PEP 배포 설정 소유다. 기존 authority snapshot import는 capability를 생성하거나 활성화하지 않는다.

### `provider_grpc_capability_sets`, `provider_grpc_capability_active`

[Migration 9](../internal/grant/store_schema_grpc_v7.sql) adds a separate catalog for unary gRPC without changing migration statements 1–8 or any HTTP catalog. The sets table stores `provider_id`, `generation`, `catalog_digest`, `canonical_json`, and `created_at`. The primary key is `(provider_id, generation)`. Staging requires an active provider, provider ownership of every referenced action, and a CAS on the latest generation; generations start at 1 and advance by one. A byte-identical retry preserves the existing row and timestamp. The active table stores `provider_id` as its primary key and the selected `generation`, `catalog_digest`, and `activated_at`. Activation compares the expected generation and digest and rechecks provider status and action ownership in the pointer update transaction. Rollback selects an earlier retained generation through the same CAS. Operators can inspect the durable active gRPC catalog via `GET /api/v1/admin/providers/{providerId}/grpc-capability-active` (`master` key only, voter-only).

**Relations:** The catalog belongs to `service_providers`. The active pointer references the exact provider, generation, and digest. Every action must belong to its provider at staging and activation. As with HTTP, provider administration can retire actions after a different generation is published. References in inactive generations remain as immutable history, including in snapshots; restore does not turn them back into authority. Activation rejects a generation whose action is missing or has another owner. Provider action deletion and replacement guard the active generation, and organization custom-action deletion also guards all retained generations, matching the existing HTTP rules for each operation. Database triggers protect the active references against direct deletion or changes to action identity or owner. Disabling a provider leaves its catalog history and pointer intact; runtime active reads (`ActiveGRPCCapabilityCatalog`) fail closed while it is disabled, whereas admin inspection (`GET /api/v1/admin/providers/{providerId}/grpc-capability-active`) reads the durable active pointer regardless of provider status.

**Why this structure:** Staging does not publish dispatch policy. A single read snapshot checks the pointer, catalog, provider status, and action ownership together; callers can include this read in a pinned authorization fence. Each enabled, case-sensitive full method maps to at most one capability across all IDs and versions. Methods use `/package.Service/Method` or `/Service/Method` with protobuf identifiers. Resource type and ID are constants; the catalog has no extractor. A catalog can contain up to 256 entries and 48 KiB of canonical JSON, with a per-capability message limit between 1 byte and 16 MiB.

The canonical JSON uses compact UTF-8, lexicographically sorted object keys, decimal integers, and no trailing newline. `contractDigest` hashes the capability object without its own digest; `catalogDigest` hashes the object with `schemaVersion` (1), `providerId`, `generation`, and `capabilities`. It includes each entry's contract digest and preserves capability array order; an empty array is `[]`. The digest format is `sha256:` plus 64 lowercase hex digits. The descriptor digest pins the exact serialized descriptor bytes. CAS inputs and timestamps are outside both hashes.

Logical snapshot envelope version 1 remains unchanged. The v7 schema digest identifies 31 tables, including both gRPC tables. Accepted v3–v6 inputs keep their original digest and 31-table inventory. Restore checks all 31 source tables and verifies the two new tables are empty for a legacy input; v6 PEP policy values are preserved, while v3–v5 still receive the v6 defaults. The restore receipt keeps the source snapshot digest.

### `provider_pep_clients`, `provider_pep_client_receipts`

V5 rebuilt both tables while retaining every existing binding and receipt, removing the application foreign key, uniqueness, and NOT NULL constraints and recreating `idx_provider_pep_clients_provider_lifecycle`. The provider foreign key and global PEP primary key remain; historical `application_id` columns were subsequently dropped in Migration v15. V6 snapshot compatibility and the appended policy columns are described below.

Exposure 같은 PEP service identity와 provider를 연결한다. `pep_client_id`는 전역 primary key라 다른 provider에 재결합할 수 없다. binding은 active/disabled/deleted lifecycle과 선택적 RFC3339 expiry를 가지며, application row와 독립적으로 fetch·decision에 사용할 수 있다. `GRANT_HTTP_CAPABILITY_PEP_CLIENT_ID`가 service auth key의 정확한 identity를 고정하며 요청 body나 provider path가 이를 선택하지 못한다. 과거 V1~V4 이력 보존용이던 `provider_pep_clients.application_id`와 `provider_pep_client_receipts.application_id` 컬럼은 Migration v15에서 `DROP COLUMN`으로 제거되었다. PEP upsert body는 `lifecycle`과 선택적 `validUntil`을 받으며 `applicationId`는 거부한다. 모든 lifecycle 변경은 `provider_pep_client_receipts`에 별도 receipt를 추가하며 capability history를 변경하지 않고, `GET /ops/providers/{providerId}/enforcers/{pepClientId}/receipts` (`master` 키 전용, `idx_provider_pep_client_receipts_lookup` 기반 최신 `policy_revision DESC, changed_at DESC, receipt_id DESC` 순, `limit` 최대 200건 및 `beforeRevision` 커서 페이지네이션 지원)로 변경 감사 이력을 조회할 수 있다.

V6는 [store_schema_pep_policy_v6.sql](../internal/grant/store_schema_pep_policy_v6.sql)을 여섯 번째 migration으로 추가한다. 기존 migration 1–5의 SQL과 checksum은 변경하지 않는다. 두 PEP 테이블에 다음 컬럼을 끝에 추가하며 테이블·인덱스·기존 canonical key는 유지한다.

| 컬럼 | 저장 제약·기본값 | 의미 |
|---|---|---|
| `authorization_mode` | TEXT NOT NULL, `application` 또는 `user`, 기본값 `application` | 서버 PEP의 인가 방식 |
| `policy_revision` | INTEGER NOT NULL, `typeof(...)='integer'`, 1..9223372036854775807, 기본값 1 | 해당 PEP 정책의 단조 증가 revision |

기존 binding과 receipt에는 application·revision 1을 채운다. 과거 receipt의 다른 값과 lifecycle·expiry는 보존하며, 과거 정책 변경에 없던 revision 이력을 추정해서 만들지 않는다. user 모드는 명시적인 설정만 허용하며 legacy 값·application 부재·토큰 형태에서 자동 전환하지 않는다.

저장소의 조건부 upsert는 같은 트랜잭션에서 provider·PEP 범위와 기대 revision을 확인하고 정책·증가한 revision·receipt를 함께 기록한다. 생성 revision은 1이며, 갱신할 때마다 증가하고 상한에서 갱신을 거부한다. 내부 호환 wrapper에서 모드를 생략하면 기존 값을 보존하고 신규 행만 application으로 생성한다. 관리 조회는 disabled·deleted·expired PEP와 비활성 provider도 조회하지만 runtime의 활성 상태 검사를 대체하지 않는다.

**릴레이션:** `provider_id`의 provider 외래 키와 전역 `pep_client_id` primary key를 유지한다. receipt는 해당 변경의 모드·revision을 보존한다. 과거 `application_id` 컬럼은 Migration v15에서 제거되었다. user 판정은 기존 `(issuer, sub)` identity가 연결한 활성 로컬 사용자·조직 membership·RBAC 관계를 사용하며 application admission은 요구하지 않는다. 모드 변경 자체는 사용자·membership·role·binding·동의를 생성하거나 복구하지 않는다.

**구조의 이유:** PEP의 정책 선택과 사용자 권한을 분리하고, 동시 관리 변경을 revision CAS로 직렬화한다. 기존 권한 테이블을 그대로 사용하므로 별도 사용자 권한 저장소나 자동 grant가 필요하지 않다. 정책과 receipt가 함께 커밋되므로 실패한 CAS가 실행 정책이나 감사 이력을 부분 변경하지 않는다.

**논리 백업·복원:** export는 V6 schema digest와 두 정책 컬럼을 포함한다. V6는 정확한 컬럼 순서, enum과 양의 int64 revision을 검증하고 user 모드·revision을 그대로 복원한다. V3/V4/V5는 기존 PEP 컬럼 순서를 정확히 검증한 뒤 복원 INSERT에서 새 컬럼을 생략하여 DB 기본값 application·1을 적용한다. legacy digest에 V6 컬럼을 넣은 snapshot은 거부한다. offline·cluster 복원 후 테이블 digest 비교는 이 두 기본값만 반영하며 나머지 authority와 receipt를 보존한다. 원본 snapshot digest와 restore admission·activation의 출처 digest는 바꾸지 않는다. 새 모드나 사용자 권한을 추론해서 복원하지 않는다.

### `actions`, `roles`, `role_actions`, `role_bindings`

권한 엔진의 원본 데이터. `actions.provider_id`는 action을 제공하는 `service_providers.id`를 가리킨다. `actions.code`는 provider 안에서만 unique이며, 같은 code를 서로 다른 provider가 재사용할 수 있다. 실제 참조 key인 `actions.id`는 전역 PK라 grant provider는 기존처럼 code를 id로 쓰고, 외부 provider action은 provider/code 조합에서 정규화한 id를 사용한다.

과거 필드 권한용 `actions.visibility_granting` 컬럼은 Migration v14에서 `DROP COLUMN`으로 제거되었다. `grantable_to_applications`와 application consent 의미는 그대로 유지한다.

`role_bindings`는 `provider_id`, `resource_type`, `resource_id`를 함께 저장한다. grant 내부 조직 권한은 `provider_id = grant`, `resource_type = organization`, `resource_id = organizations.id`로 표현한다. 일반 외부 리소스는 해당 provider의 resource type/id를 그대로 저장하며, grant는 외부 리소스 존재 여부를 스키마에서 검증하지 않는다. 폐기된 Exposure 전용 mapping은 적용하지 않으며 범용 capability가 정의한 resource tuple을 사용한다.

`agreements`는 별도 테이블로 다시 살아났지만, `role_bindings.agreement_id`는 물리 FK 없이 앱 레벨로 검증한다.
grant 조직 간 권한은 active `agreements`가 있어야 cross-org binding을 만들 수 있다.

과거 `account` provider에 남아 있던 `organization.*` action과 `organization` resource binding은 schema migration에서 `grant` provider로 이동한다. 동일 logical binding이 이미 `grant`에 있으면 legacy `account` row의 active 상태와 agreement 참조를 `grant` row에 병합한 뒤 legacy row를 삭제한다.

### `role_action_field_views` *(Migration v13에서 폐기)*

과거 field-authorization 스키마였으며 Migration v13에서 `DROP TABLE`로 제거되었다.

### `field_view_policy_audit_outbox` *(Migration v13에서 폐기)*

과거 필드 열람 정책 교체 audit outbox 스키마였으며 Migration v13에서 `DROP TABLE`로 제거되었다.

### `applications`, `application_redirect_uris`, `application_actions`, `application_grants`, `application_grant_actions`

API/OAuth application와 사용자 consent grant. active grant unique 제약과 action subset 검증 때문에 grant 경계에 남긴다.

**운영용 first-party action admission:** `PUT /api/v1/admin/orgs/{organizationId}/apps/{applicationId}/actions/{actionId}`는 master key 전용 voter API이며 성공 시 204를 반환한다. bearer management 권한으로 호출할 수 없으며 management capability catalog에도 포함하지 않는다. 같은 트랜잭션에서 조직이 활성 상태이고 앱이 해당 조직의 active/ready, first-party/auto-approve 상태인지 확인한다. 유효한 security mutation lease가 없어야 하며, 대상 action은 활성 provider에 속하는 canonical ID이고 application에 부여할 수 있어야 한다. 조건이 충족되지 않으면 409로 거부한다. 최대 999개 제한 안에서 `(application_id, action_id)` 연결 하나만 idempotent하게 추가한다. 이미 있는 연결도 현재 조건을 다시 검사한다.

**릴레이션과 구조의 이유:** 이 운영 API는 기존 `application_actions` 관계만 추가하며 테이블이나 컬럼을 추가하지 않는다. 기존 action 연결, role 권한, 사용자 consent grant, trust 설정, identity 연결을 변경하지 않는다. 따라서 이미 신뢰된 앱에 필요한 capability 하나를 허용하면서 사용자의 별도 권한 검증을 유지한다. 조직 API의 trusted application action 변경은 계속 403으로 거부한다.

PocketBase 모드에서는 조직 앱 생성 시 `provisioning_status = ready`, `oauth_client_id = NULL`을 저장한다. 별도 OIDC client 생성 절차가 없기 때문이다. Rauthy와 Goauthy 모드에서는 provider client를 확인할 때까지 앱은 unprovisioned다. 이 상태는 인증 연동 준비만 뜻하며, `first_party = 0`과 `consent_policy = explicit` 및 application action·사용자 권한 검증은 그대로 유지한다.

`applications.oauth_client_id`는 Migration v14에서 기존 `rauthy_client_id`를 IdP 중립 이름으로 변경한 컬럼이다(JSON 필드명 `oauthClientId`). Rauthy와 Goauthy 모드의 새 조직 앱 생성은 IdP client ID를 발급하지 않고 NULL과 unprovisioned 상태를 저장한다. 플랫폼 PUT identity-binding의 읽기 전용 어댑터가 manifest를 검증한다. Goauthy는 설정된 application의 confidential bootstrap client만 지원하며 기존 introspection Basic 자격 증명으로 `/oidc/client-configuration`을 읽는다. 허용 `audience`에 resource가 포함되고 `default_aud`가 정확히 `[resource]`여야 한다. 성공 시 검증한 로컬 상태가 변하지 않았는지 트랜잭션에서 다시 확인하고 client ID와 ready를 원자 저장한다. 기존 검증 완료 데이터는 보존하며 준비된 앱을 다른 client ID로 재연결할 수 없다. Grant는 외부 클라이언트나 secret을 변경하지 않는다.

`applications.oauth_client_id`는 외부 OAuth/OIDC client와 연결된 실제 값에 대해 전역 partial unique index(`idx_applications_oauth_client_id_unique`)를 가진다. legacy row의 `NULL`, 빈 문자열, SQLite 기본 `TRIM` 기준의 ASCII space-only 문자열은 미연결 값으로 보아 index와 migration 중복 검사에서 제외한다. 기본 `TRIM`이 제거하지 않는 탭 등의 문자는 실제 client id 문자로 간주해 unique 제약을 적용한다. application authz는 토큰에서 검증한 비어 있지 않은 `client_id`를 이 컬럼의 `ready` application에 정확히 하나 매핑하며, 같은 조직의 active/ready application이 아니면 fail closed한다.

`first_party = 1`과 `consent_policy = auto_approve`의 조합만 trusted application이다. 조직 API는 이 두 값을 생성·수정하지 못하며 master trust API만 동시에 승격하거나 해제한다. trust 승격은 기존 active explicit grant를 같은 트랜잭션에서 revoke해 trusted 상태에 explicit grant가 남지 않게 한다. trusted application의 조직 보안 설정 변경은 write boundary에서 거부된다. `security_mutation_token`과 `security_mutation_expires_at`은 action set 같은 권한 상태 변경과 trust 변경을 직렬화하는 10분 lease다. 정상·실패 경로에서는 token을 해제하고, 프로세스 중단 시에는 만료 뒤 다음 변경이 stale lease를 회수한다.

`application_grants`는 `(user_id, application_id, organization_id)`의 active row를 하나만 허용한다. 사용자 self-consent PUT은 body의 action 목록만 받아 exact 로그인 사용자에 대해 active grant를 natural-key upsert하고 grant/action 전체 교체를 원자적으로 수행한다. 같은 사용자의 첫 PUT이 동시에 실행되어도 partial unique key의 conflict update로 하나의 active grant에 수렴한다. application이 same-org active explicit non-trusted 상태이고 사용자가 active member이며 action이 현재 `application_actions`의 exact subset인지는 같은 트랜잭션에서 재검증한다. 최대 999개 action은 250개씩 multi-row insert해 Raft transaction statement 수를 제한한다. `application_consent_assertions`는 consent와 application security/trust 트랜잭션의 CHECK 기반 내부 assertion용 임시 row만 담고 성공 시 즉시 비워지며, 실제 action id를 sentinel로 사용하지 않는다. application action을 축소하면 stale grant action도 같은 트랜잭션에서 제거되며, 권한 판정도 항상 현재 `application_actions`와 다시 join한다. revoke는 active grant를 idempotent하게 revoked 상태로 바꾼다.

`application_redirect_uris`는 provisioning manifest를 위한 application별 redirect URI 목록이며 key는 `(application_id, redirect_uri)`다. 조직 `POST /apps`는 선택적 단일 `redirectUri`만 받고 application row와 같은 transaction에서 0 또는 1개 row를 저장한다. 생략하면 legacy와 동일한 빈 manifest다. URI는 canonical absolute HTTPS 또는 explicit-port loopback-IP HTTP만 허용하며, 조직 redirect mutation API는 없다. verify는 strong read로 local row가 정확히 0 또는 1개인지와 유효성을 확인하고 Rauthy의 redirect URI 배열이 빈 배열 또는 canonical 저장값 하나와 byte-for-byte 일치할 때만 ready로 전환한다.

## 제거된 테이블

`ensure_schema_only()`는 아래 테이블을 더 이상 생성하지 않고, 기존 DB에 남아 있으면 삭제한다. 이 테이블들이 사용하던 `plant.*`, `asset.*`, `document.*`, `cert-data.*`, `cert_data.*`, `organization.plant.*`, `organization.credential.use` action catalog와 role/application 참조도 함께 삭제한다. 이 cleanup은 과거 이름인 `account` provider에 남아 있는 동일 범위의 stale 권한 row도 함께 제거한다.

- `agreement_documents`
- `assets`
- `asset_profiles`
- `registries`
- `registry_accounts`
- `registry_projects`
- `data_sources`
- `generation_data`
- `rate_data`
- `rate_data_old_real_value`
- `energy_certificates`
- `auth_credentials`
- `certificates`
- `cert_gateway_challenges`
- `crawl_task_tokens`
- `credential_bindings`
- `country_capabilities`
- `sync_runs`
- `sync_run_items`
- `effective_organization_asset_actions`
- `effective_user_asset_actions`
- `effective_user_asset_visibility`
- `effective_organization_plant_actions`
- `effective_user_plant_actions`
- `effective_user_plant_visibility`
- `plants`
- `generation_records`
- `rate_records`
- `rec_records`
- `documents`

## 주요 릴레이션

### Provider 액션 lifecycle 정리

내부 등록 API의 lifecycle 의미는 다음과 같다. 물리적 테이블·컬럼·인덱스나 canonical key는 변경하지 않는다. 구현·검증 상태는 [등록 API 관리](registration-api-management.md)를 따른다.

- 활성 `provider_http_capability_sets`의 catalog가 참조하는 액션은 Provider 액션 전체 교체로 삭제할 수 없다. 해당 참조가 없는 catalog를 먼저 활성화해야 하며, 활성화 시 현재 액션 레지스트리와의 참조도 다시 검증한다.
- `actions.grantable_to_applications`를 false로 변경하면 해당 액션의 `application_actions`와 `application_grant_actions` 연결을 제거한다. `role_actions` 연결은 유지한다. 액션 자체를 삭제할 때의 기존 역할·앱·동의 연결 정리와는 구분한다.
- Application의 액션 선택은 활성 Provider의 앱 부여 가능 액션만 허용한다. 조직별 후보 조회도 같은 조건을 사용하며, 후보에 나타나는 사실은 사용자 RBAC나 리소스 binding을 대신하지 않는다.

#### 역할·앱 액션의 개별 연결

역할과 앱의 액션 연결은 전체 교체(`PUT .../actions`)와 개별 추가·삭제(`PUT/DELETE .../actions/{actionId}`)를 지원한다. 개별 조작은 다른 연결을 보존한다.

- `role_actions`: `(role_id, action_id)`는 복합 PK다. 개별 PUT은 `ON CONFLICT DO NOTHING`으로 연결을 추가하고, 개별 DELETE는 해당 row만 제거한다.
- `application_actions`: `(application_id, action_id)`는 복합 PK다. 개별 PUT은 멤버십을 추가하고, 개별 DELETE는 해당 row만 제거한다. `application_grant_actions`의 stale row도 같은 트랜잭션에서 정리한다.

단일 액션 변경 시 전체 목록을 다시 보내지 않으므로 다른 액션의 동시 변경을 덮어쓰지 않는다. 개별 PUT·DELETE는 멱등적이다. 같은 액션에 대한 상반된 변경은 트랜잭션 실행 순서를 따른다.

#### Provider 액션 개별 관리

Provider 액션은 전체 교체(`PUT`) 외에 개별 생성(`POST`), 수정(`PATCH`), 삭제(`DELETE`)를 지원한다.

- `POST /api/v1/admin/providers/{providerId}/actions`: 새 액션을 생성한다. ID는 `providerId.code`로 정규화한다.
- `PATCH /api/v1/admin/providers/{providerId}/actions/{actionId}`: 기존 액션의 이름, 설명, 위험 수준 등을 수정한다. 전체 교체와 달리 다른 액션에 영향을 주지 않는다.
- `DELETE /api/v1/admin/providers/{providerId}/actions/{actionId}`: 액션과 모든 참조를 삭제한다. 활성 catalog가 참조하는 액션은 삭제할 수 없다.

#### 동시성 제어 (Concurrency control)

액션 멤버십과 consent 교체는 `If-Match`/`ETag` 헤더로 동시성 제어를 지원한다.

- Provider·역할·앱 액션 목록과 현재 동의의 GET 응답은 본문과 같은 strong SQL snapshot에서 계산한 `ETag`를 반환한다. 액션 메타데이터 변경도 태그에 반영한다.
- 전체 교체 PUT은 해당 GET에서 얻은 `If-Match`가 필수다. 현재 동의가 없는 최초 생성에는 `If-None-Match: *`를 사용한다.
- 누락은 `428`, 불일치는 `412`다. 읽기 이후 쓰기 직전 상태도 동일 트랜잭션의 assertion으로 비교한다. 비교용 snapshot은 기존 `grant_import_payloads`에 불변 청크로 준비하며 권한 판정에는 사용하지 않는다.
- 개별 액션 추가·삭제와 메타데이터 PATCH에는 전체 목록 ETag를 요구하지 않는다. 같은 필드를 동시에 PATCH하면 나중 트랜잭션의 값이 남는다.

이 메커니즘은 오래된 전체 목록으로 다른 요청의 변경을 덮어쓰는 일을 막는다. 테이블·컬럼 추가는 없다.

이 구조의 이유는 catalog가 사라진 액션을 계속 참조하지 않도록 하고, 앱에 대한 부여 중단이 과거 동의로 되살아나지 않도록 하기 위해서다. 역할 자체의 권한 정의와 앱이 사용할 수 있는 권한을 구분하므로 앱 부여 가능 여부만 변경했을 때 역할 연결은 보존한다.

- Patch Data의 42개 컬렉션 읽기 카탈로그는 기존 `role_bindings.(provider_id, resource_type, resource_id)`와 `role_actions.action_id`를 사용한다. `provider_id`는 `patch-data`, resource type은 컬렉션 이름이며 `plants`만 기존 `plant`를 유지한다. action ID는 `patch-data.<resource_type>.read`다. 컬렉션 이름과 PocketBase ID 경로는 동일한 canonical tuple을 사용하고 resource ID는 응답 레코드의 `id`다.
- 뷰도 독립된 resource type을 사용한다. 원본과 뷰의 레코드 ID가 같거나 업무 relation이 연결되어 있어도 권한을 전파하지 않는다. 조직 및 발전소 권한 import가 새 컬렉션의 binding을 자동 생성하지 않는다. 스키마 DDL과 기존 canonical key의 의미는 변경하지 않는다.

### 컬렉션 읽기 권한 구조의 이유

PocketBase service token은 자체 사용자 규칙을 우회할 수 있으므로 업무 relation을 근거로 허용 범위를 확대하지 않는다. 목록은 각 canonical record binding을 기존 membership·application·consent 평가기로 검사해 허용 ID를 만들고, 상세 조회는 같은 action/resource tuple을 검사한다. `patch_data_collections.json`은 경로와 검색 가능한 scalar 필드만 선언하며 실제 권한이나 응답 필드 마스킹을 생성하지 않는다. 비밀번호 및 업무 계정 컬렉션을 포함한 읽기 action은 전체 레코드 접근을 뜻한다. 운영자는 해당 데이터에 접근 가능한 주체에게만 명시적으로 부여해야 한다. 등록 및 activation 절차는 [카탈로그 현황](catalog-coverage.md)에 설명한다.

### 컬렉션 변경 및 파일 권한 릴레이션

30개 base 컬렉션 생성은 `patch-data.<resource_type>.create`와 `(patch-data, collection, 컬렉션 이름)`을 함께 검사한다. 수정 및 삭제는 각각 `.update`, `.delete`와 기존 레코드 tuple을 검사한다. 파일이 있는 5개 컬렉션의 다운로드는 `.file.read`와 같은 레코드 tuple을 사용하며 일반 `.read`나 업로드 권한으로 대신할 수 없다. 이름/ID URL alias는 이 canonical key를 공유한다. `org_parent_map`은 원본 hook이 만드는 62자 hex ID를 수용하도록 `asciiToken` 추출기를 사용한다. 원본 키의 의미를 바꾸지는 않는다.

이 구조는 native API의 전체 작업 단위를 권한으로 표현한다. relation 변경, hook 및 cascade 부작용도 해당 쓰기 권한에 포함하며 관련 레코드별 권한을 추가로 검사한다고 주장하지 않는다. PocketBase 업무 데이터의 관계를 Grant 권한으로 자동 전개하지 않고 새 권한은 명시적 action/role/binding으로만 부여한다. 뷰에는 변경 권한을 발행하지 않는다.

큰 provider action manifest는 기존 `grant_import_payloads`에 `kind='provider-actions'`로 불변 문자열 조각을 먼저 저장한다. 한 최종 transaction에서 전체 action 교체, 생략된 action의 role/application/consent 연결 삭제, staging 정리를 함께 수행한다. 중간 chunk는 권한 판단에 사용하지 않으며 최종 실패 시 기존 권한을 유지한다. 실패한 요청의 참조되지 않는 staging 조각이 남을 수 있다. 새 테이블이나 DDL 변경은 없다.

- `user_identities.user_id` -> `users.id`는 애플리케이션 관계다. 물리 FK는 없으므로 V4 atomic rebuild 전에 `user_identities`를 참조하는 FK가 없는 것을 확인했다.
- `organization_memberships.user_id` -> `users.id`
- `organization_memberships.organization_id` -> `organizations.id`
- `organization_party_links.organization_id` -> `organizations.id`
- `organization_party_links.party_id` -> `parties.id`
- `groups.organization_id` -> `organizations.id`
- `group_memberships.group_id` -> `groups.id`
- `group_memberships.organization_membership_id` -> `organization_memberships.id`
- `agreements.grantor_organization_id` -> `organizations.id`
- `agreements.grantee_organization_id` -> `organizations.id`
- `actions.provider_id` -> `service_providers.id`
- `provider_http_capability_sets.provider_id` -> `service_providers.id`
- `provider_http_capability_active.(provider_id, generation)` -> `provider_http_capability_sets.(provider_id, generation)`
- `provider_grpc_capability_sets.provider_id` -> `service_providers.id`
- `provider_grpc_capability_active.(provider_id, generation, catalog_digest)` -> `provider_grpc_capability_sets.(provider_id, generation, catalog_digest)`
- `provider_pep_clients.provider_id` -> `service_providers.id` (과거 `provider_pep_clients.application_id` 및 `provider_pep_client_receipts.application_id`는 Migration v15에서 제거됨)
- `roles.organization_id` -> `organizations.id`
- `role_actions.role_id` -> `roles.id`
- `role_actions.action_id` -> `actions.id`
- `role_bindings.role_id` -> `roles.id`
- `role_bindings.agreement_id` -> `agreements.id`
- `role_bindings.subject_organization_id` -> `organizations.id`
- `role_bindings.provider_id` -> `service_providers.id`
- `application_redirect_uris.application_id` -> `applications.id`
- `application_actions.application_id` -> `applications.id`
- `application_actions.action_id` -> `actions.id`
- `application_grants.user_id` -> `users.id`
- `application_grants.application_id` -> `applications.id`
- `application_grants.organization_id` -> `organizations.id`
- `application_grant_actions.application_grant_id` -> `application_grants.id`
- `application_grant_actions.action_id` -> `actions.id`

## 주의할 점

- `cert-data` 저장/실행 모델은 별도 프로젝트에서 다시 정한다.
- `role_bindings.resource_type`은 `provider_id`와 함께 해석한다. `grant/organization`만 grant가 직접 존재 검증하고, 외부 provider resource는 해당 서비스가 후보 목록을 넘긴 뒤 `/api/v1/authz/filter`로 걸러야 한다.
- coarse readiness는 core authorization schema만 확인한다. 보존 field table의 존재, 누락, shape는 readiness 조건이 아니고 활성 row 여부는 별도 startup compatibility 검사에서 fail closed한다.
- field 정책이 활성화됐던 migrated DB는 coarse 바이너리가 자동 정리하지 않는다. 배포 전에 별도의 forward migration 또는 검증된 restore 계획이 필요하다.

## Go/Rhiza storage port

현재 스키마(Migration v16 기준)는 활성 Grant 테이블 31개(내부 staging `grant_import_payloads` 1개, 트랜잭션 검증용 `application_consent_assertions` 1개, CQRS 투영 `provider_authz_projection` 1개 포함)를 유지한다. 사용하지 않던 import/capability
assertion 테이블 2개, 중복 capability projection, V2 authority snapshot 저장 기능, 그리고 Migration v13에서 폐기된 레거시 테이블 5개를 제거했다.
실제 transaction 검증은 공통 `application_consent_assertions`를 계속 사용한다.
membership, party 사업자번호, group membership, activation sequence/receipt의 중복 인덱스
5개는 제거했지만 같은 키를 강제하는 PK/UNIQUE 제약은 유지한다. Migration v14에서는 `provider_pep_client_receipts` 조회용 `idx_provider_pep_client_receipts_lookup`과 `idx_applications_oauth_client_id_unique`를 유지한다.

### v0.29.0 V15 데이터베이스를 V16으로 올리기

v0.29.0(`ec2f697`)과 같은 V1~V15 마이그레이션 이력과 호환되는 Rhiza 저장 형식을 쓰는 기존 Grant DB라면 **별도 SQL 실행이나 DB 재생성이 필요 없다.** V16은 인덱스만 추가한다. `v15`라는 표기만으로 다른 이력의 DB나 논리 백업의 호환성을 판단하지 않는다.

1. 기존 DB를 보존하고 [배포 순서](partition-pagination.md#rollout-and-incident-checks)에 따라 인가 트래픽을 중지한다. V16이 포함된 Grant **voter**를 기존 설정과 데이터 경로로 시작한다. [직접 실행 경로](../internal/grant/runtime.go)는 준비 단계에서 `Store.Migrate`를 호출한다. [관리형 경로](../internal/grant/managed_runtime.go)는 `VerifySchema`가 V16 인덱스 누락을 감지하면 마이그레이션을 실행한다. learner만 재시작해서는 원본 DB가 바뀌지 않는다.
2. 시작이 완료되면 아래 쿼리로 [세 인덱스](#provider-단위-cqrs-권한-투영-테이블-rhiza-pkgpartition)의 대상 테이블과 정의를 확인한다. 인덱스를 직접 만들거나 마이그레이션 원장을 수정하지 않는다.

```sql
SELECT tbl_name, name, sql FROM sqlite_schema
WHERE type = 'index' AND name IN (
  'idx_pap_kind_partition_role', 'idx_pap_agreement', 'idx_role_bindings_active_agreement'
) ORDER BY name;
```

3. 인덱스 생성과 투영 갱신은 별개다. V15 fixture에 `provider_status.payload_json`의 `$.revision`이 없을 수 있다. 각 provider에 대해 voter에서 `POST /ops/partition/refresh?providerId=<id>`를 실행하고 같은 버전의 learner를 동기화한 다음 허용·거부 사례를 확인한다. 구버전 voter가 다시 투영을 쓰면 revision이 사라질 수 있다.

[회귀 테스트](../internal/grant/store_agreement_projection_migration_test.go)는 V15 원장과 데이터가 있는 로컬 DB를 닫고 새 voter로 열어 인덱스 생성, 데이터 보존, 삭제된 원본의 잔여 권한 제거 및 재기동을 확인한다.

### 과거 비호환 스키마와의 구분

아래 호환성 제한은 V16 인덱스 추가가 아니라 과거의 canonical schema 교체에 관한 것이다. migration과 snapshot 버전 번호를
올리거나 이전 DB/snapshot 변환기를 추가하지 않았다. 이전 Go DB는 migration checksum이
달라 재사용할 수 없으며, 이전 logical snapshot은 schema digest/table inventory가 달라
restore 검증에서 거부된다. 기존 데이터 경로에 덮어쓰거나 자동 삭제하지 않는다.
새 스키마로 만든 별도 데이터 경로와 snapshot을 사용해야 한다.

`grant`의 Go 런타임 정식 스키마는 [store_schema.sql](../internal/grant/store_schema.sql), 기본 인덱스는 [store_indexes.sql](../internal/grant/store_indexes.sql)(`role_bindings` 활성 역조회용 커버링 부분 인덱스 `idx_role_bindings_active_lookup` 포함), authz 조회 인덱스는 [store_schema.go](../internal/grant/store_schema.go)(`idx_role_bindings_resource_lookup` 및 migration 12에서 추가된 조직 단위 스코프 조회용 `idx_role_bindings_org_scope` 포함)에 정의되어 있다. Rhiza
applies the 16 named migrations through its replicated migration ledger (migration 13 drops retired legacy tables `organization_hierarchy_edges`, `auth_identity_cache`, `grant_restore_activation`, `role_action_field_views`, and `field_view_policy_audit_outbox` after `coarsePreflight` verifies no active legacy field-view rows exist; migration 14 drops unused columns `organizations.business_no` and `actions.visibility_granting`, renames `applications.rauthy_client_id` to `applications.oauth_client_id` with `idx_applications_oauth_client_id_unique`, and adds `idx_provider_pep_client_receipts_lookup`; migration 15 drops legacy `application_id` columns from `provider_pep_clients` and `provider_pep_client_receipts` and adds `idx_task_delegations_user_org_expires`; migration 16 adds the three voter indexes described below). Existing
Hiqlite directories are never opened as Rhiza stores; use the explicit, separate-path
export/restore procedure in [backup-restore.md](backup-restore.md).

`grant_import_payloads(import_id, kind, ordinal, payload)` is internal immutable staging
for Patch Data authority imports. Its composite primary key identifies a staged input
chunk; it is not queried by any authorization evaluator. Batches stay below Rhiza's
128 KiB certified-command bound. Only the final replicated transaction checks the prior
generation, validates canonical ownership, replaces canonical rows and provenance,
updates the receipt, and removes that import's staged chunks. A failed final transaction
leaves all canonical authority unchanged. Interrupted staging can leave unreferenced
chunks; the import ID binds the full input digest and retrying requires byte-identical
chunk payloads. A different payload cannot overwrite an existing staged chunk.
This table is excluded from logical application backups because it is not authoritative.

Application-consent assertion rows are temporary transaction checks. The Go mutation
boundary removes successful assertion rows in the same transaction. Failed assertions
roll back the mutation, its receipt, and all assertion inserts.

Logical snapshots contain the complete canonical table/column inventory, per-table row
counts and SHA-256 digests. Restore writes only a new, isolated directory. A pending
restore marker blocks normal startup until all table digests match and a verified
cutover marker has been written. The original Hiqlite database and export are retained.

Fresh multi-voter logical restore uses an explicit, previously empty S3 prefix and a
new target cluster identity. `grant_restore_activation(id, snapshot_digest, cluster_id,
activated_at)` is an internal replicated admission receipt (migration 3), excluded
from application snapshots. Every configured voter must acknowledge the same prepared
source snapshot and member set before opening Rhiza. An immutable local admission
marker prevents reuse of an occupied data directory. Canonical tables are restored
with a single transaction, including an empty-target assertion and the activation
receipt; staged input never affects authorization reads. Startup returns only after
all restored table digests match. Interrupted staging or activation can retry the same
admission; it cannot select another snapshot or target identity. Existing source data
and object-store prefixes are preserved. See [backup-restore.md](backup-restore.md)
for the preparatory command and the distinction from offline single-voter restore.

PocketBase identity 분리로 `user_identities.issuer`, `collection_id`와 4-part unique key가 추가됐다. V1 authority import의 `users`는 `issuer`, `collectionId`를 필수로 전달하며 canonical user digest frame에도 포함한다. 내부 `userId` 및 membership/binding 참조는 바꾸지 않는다. 인증을 통해 생성한 identity와 import identity는 이 namespace가 정확히 같을 때만 같은 사용자를 가리킨다. 기존 `(patch-data, raw ID)`를 자동 재연결하지 않으며 기존 DB/backup은 schema checksum 변경으로 거부한다. 버전 alias나 자동 마이그레이션은 없고 실제 데이터 삭제는 수행하지 않았다.

### Catalog-driven record list scopes

Capability canonical JSON may include a bounded record-scope policy (`maxIds` up to 250); no separate scope table or materialized permission copy is created. Voter evaluation resolves authorized resource IDs in a single bounded reverse-lookup query (`LookupResources`, accelerated by `idx_role_bindings_org_scope`), enforcing membership, role, agreement, application scope, and consent within one fenced applied slot. Partition learners evaluate record-scope queries locally against `provider_authz_projection` using the organization and resource-type prefix of `idx_pap_resource_check` for scope lookup and a slot-pinned `ScopeSnapshot` cache. Optional `containerScope` allows an explicit `(resourceType, resourceId, actionId)` collection-level grant without overloading `*` (which retains no wildcard meaning). When `responseEnvelope` is configured on `recordScope` and authorized IDs exceed `maxIds`, the decision returns `overflow: true` so Exposure can switch to Tier 2 streaming post-filtering instead of failing closed; without `responseEnvelope`, overflow continues to return `503`. Constant list targets remain request bindings, not collection-wide authority.

## 배치 권한의 canonical 관계

배치 계약은 `provider_http_capability_sets.canonical_json` 내부의 `batch` 정책으로 저장하며 새 테이블은 추가하지 않는다. 정책이 참조하는 child capability는 같은 generation의 활성 mutation 계약이어야 한다. Patch Data의 배치 루트는 `patch-data.batch.execute` action과 `(patch-data, batch, patch-data)` resource tuple을 사용하고, 이를 허용해도 child 레코드/컬렉션 권한을 대신하지 않는다. 원본 body digest와 ordered child digest를 함께 응답에 결합하고, 동일한 fenced snapshot에서 루트 및 모든 child의 membership/application/role/consent를 평가한다.

PUT upsert는 catalog의 명시적 create/update 계약 쌍을 참조한다. 요청 ID가 있으면 collection 생성 권한과 해당 record 수정 권한을 모두 요구하고, 없으면 생성 권한만 요구한다. 존재 여부를 미리 조회하여 권한을 선택하지 않는다. 실제 PocketBase transaction은 변경하지 않으며, 권한 실패 시 원본 배치 전체를 upstream에 보내지 않는다.

## 응답 관계 확장의 canonical 관계

`provider_http_capability_sets.canonical_json`에는 선택적 `responseResources` 그래프를 한 번만 저장한다. 그래프가 없으면 JSON 필드를 생략하여 기존 catalog digest를 유지한다. 각 노드의 action/resource type 및 record ID/collection identity 필드와 명시적 relation edge를 catalog digest에 포함한다. 개별 GET 계약은 `responseAuthorization.rootKey`로 그래프를 참조하며 새 DDL이나 업무 DB 테이블은 만들지 않는다.

Patch Data 그래프는 고정 schema snapshot의 42개 컬렉션과 공개 relation 필드 74개에서 추출했다. 뷰는 독립적인 노드/action/resource type을 유지한다. 관계 edge는 조회 경로만 선언하며 권한을 전개하지 않는다. 응답의 루트와 관련 레코드는 각각 기존 role/application 권한을 충족해야 한다. 원본 응답 hash, 길이, 순서가 있는 reference digest를 같은 요청에 결합하고 한 fenced snapshot에서 다시 판단한다. 목록은 collection 이름의 가상 grant를 요구하지 않고 기존 목록 admission 및 반환된 root ID를 재검사한다.

### 최신 business schema 통합

Patch Data `af6b560`의 최신 snapshot과 인증 분리 브랜치를 통합한 목록은 base 31개와 view 11개다. 이 중 `rsd_command_tasks`는 native API rule이 업무 상태 전이를 제한하므로 superuser 경로에서 쓰기를 허용하지 않는다. manifest의 `readOnly`가 CRUD 및 batch upsert 생성을 막으며 조회 권한만 등록한다. 나머지 base 30개의 전체 레코드 변경 권한은 기존 의미를 유지한다. MFA challenge/send-window 두 컬렉션은 Patch Auth 내부 상태로 분리하여 사업 리소스 graph에 포함하지 않는다.

### 플랫폼 관리 인증과 권한 관계

`X-Grant-Master-Key` 헤더가 없을 때 플랫폼 관리 라우트에서 bearer 토큰으로 대체 인증이 가능하다. `GRANT_MANAGEMENT_ORGANIZATION_ID` 환경 변수로 설정된 신뢰된 운영 조직만이 이 경로를 사용할 수 있다. 미설정 시 bearer 관리는 비활성화된다.

**인증 흐름:**

1. `X-Grant-Master-Key`가 유효하면 기존 master 인증이 적용된다. 잘못된 값은 bearer로 전환되지 않고 401을 반환한다.
2. 기존 master 인증 라우트에서 헤더가 없으면 `LookupManagementRoute(method, path)`로 등록된 플랫폼 라우트인지 확인한다. bootstrap처럼 등록되지 않은 master 라우트는 401을 반환한다. 일반 사용자 라우트의 인증 방식은 그대로 유지한다.
3. 플랫폼 라우트이면 bearer 토큰과 `X-Organization-ID` 헤더를 추출하여 `AuthorizePlatformManagement`를 호출한다.

**`AuthorizePlatformManagement(ctx, token, org, actionCode)` 검증:**

- `ManagementOrganizationID`가 설정되어 있어야 한다 (없으면 503).
- 요청 `org`가 설정된 관리 조직과 정확히 일치해야 한다 (불일치 시 403).
- `Authenticate`로 토큰의 외부 주체가 활성 사용자이고 관리 조직의 활성 구성원인지 확인한다.
- `CheckApplicationAuthorizations`로 토큰에 연결된 애플리케이션의 허용 액션과 사용자 역할을 확인한다. 신뢰된 앱은 명시적 동의를 생략하며, 그 외 앱에는 해당 액션에 대한 활성 사용자 동의가 필요하다.

**릴레이션:** 기존 `actions` → `role_actions` → `role_bindings` 관계로 세부 관리 권한을 등록한다. 플랫폼 API는 `(grant-management, platform, grant)`, 조직 API는 `(grant-management, organization, 조직 ID)`, 사용자 정보와 provider 목록은 `(grant-management, service, grant)` 리소스를 사용한다. `application_actions`와 신뢰 설정 또는 `application_grants`·`application_grant_actions`가 앱의 사용 범위를 추가로 제한한다. 새 테이블이나 컬럼은 없다.

**구조의 이유:** 리소스 유형으로 관리 범위를 구분하고, 설정으로 지정한 운영 조직인지도 별도로 검사한다. 다른 조직이 같은 플랫폼 리소스에 역할을 연결해도 이 조직 검사를 통과하지 못한다. 운영 조직의 역할 관리자는 플랫폼 권한을 부여할 수 있으므로 해당 조직은 운영자 전용으로 관리해야 한다.

**기존 관리 권한 이전:** `grant-management.manage` 정의를 보존하는 것은 이전 카탈로그의 운영·롤백을 위한 것이며 새 액션으로 권한을 전개하지 않는다. 이전 세 그룹 경로를 계속 허용하려면 활성화 전에 해당 역할의 `role_actions`, 앱의 `application_actions`, 비신뢰 앱 사용자의 `application_grant_actions`에 `grant-management.groups.read`, `.groups.create`, `.groups.delete`를 명시적으로 추가해야 한다. 기존 조직 리소스 바인딩은 재사용한다. 동의는 사용자 동의 API로 갱신하며, 이전 `manage` 권한을 전체 관리 권한으로 자동 확대하지 않는다. 이 데이터 이전이 완료되지 않으면 이전 카탈로그를 유지한다.

**가입 전 본인 식별:** 조직이 없는 사용자를 위한 정확한 네 HTTP 경로와 저장 관계는 아래 조직 없는 온보딩 절을 따른다. 조직 선택 이전에는 로컬 사용자 존재나 조직 멤버십을 전제로 하지 않지만, 외부 인증과 설정된 신뢰 관리 앱 및 명시적인 Action 등록을 검사한다. 새 테이블이나 컬럼은 없다.

**Actor attribution:** bearer 경로에서 `WithManagementActor(ctx, userID)`로 컨텍스트에 인증된 사용자 ID를 저장한다. 마스터 경로에서는 `"grant-master"`가 기본값으로 유지된다. `ActivateHttpCapabilityGenerationAdmin`과 `SetProviderPepClientAdmin`은 `ManagementActorFromContext(ctx)`를 사용하여 기록된 actor를 결정한다.

**비활성 조직 재활성화 PDP 경로:** `POST /api/v1/orgs/{organizationId}/reactivate`만 조직 활성 상태 검사를 예외 처리한다. `managementReactivationCapability`와 SQL은 정확한 `grant-management.organization.reactivate` 액션, 자기 조직 리소스, 일치하는 조직 경로를 요구한다. 앱 ID를 유지하므로 역할·앱 허용 액션·신뢰 또는 동의 검사는 계속 적용된다. 원본 API는 별도로 `organization.permission.manage` 권한을 확인한다. 일반 관리 요청은 비활성 조직에서 계속 거절하며, 예외 경로에는 `recordScope`, `batch`, `responseAuthorization`를 사용할 수 없다.

### 인증 identity 연결 원칙

모든 인증 어댑터는 정확한 `user_identities` 매핑만 재사용한다. 매핑이 없으면 새 내부 사용자 ID를 발급하고 identity만 생성한다. Rauthy에서도 이메일 일치나 외부 subject와 내부 사용자 ID의 문자열 일치로 기존 사용자를 자동 채택하지 않는다. 기존에 등록된 매핑과 membership/binding은 그대로 보존한다. 매핑 없이 이메일에 의존하던 레거시 계정은 운영자가 소유권을 확인하여 명시적으로 연결해야 한다. 이 원칙은 일반 로그인으로 초기 소유자 등록의 승인 경계를 우회하지 못하게 하기 위한 것이다. 테이블 구조와 canonical identity key는 바뀌지 않는다.

## 관리 수명주기의 릴레이션과 구조의 이유

이번 변경은 테이블·컬럼·인덱스나 canonical key를 추가하지 않으며, 기존 row의 수명주기와 연결 의미를 다음처럼 명시한다. HTTP 계약은 [API 수명주기](api-lifecycle.md)에 있다.

- 조직 생성은 `organizations`와 owner `organization_memberships`를 같은 트랜잭션으로 생성한다. 플랫폼 생성은 명시한 기존 활성 사용자를 owner로 삼고, 본인 생성은 검증된 현재 사용자를 새 조직의 owner로 삼는다. 어느 경로도 IdP 계정을 만들거나 기존 조직의 소유자를 덮어쓰지 않는다.
- 구성원 제거는 `organization_memberships.status=inactive`로 이력을 남긴다. 해당 소속의 `group_memberships`, 해당 사용자와 소속 조직의 개인 `role_bindings`를 제거하고 조직 내 활성 `application_grants`를 revoked로 전환한다. owner 제거는 거절한다. 재등록은 기존 소속 row를 재활성화하지만 제거한 개인 권한·그룹·동의는 복원하지 않는다. 조직 전체 Binding은 제거 대상이 아니므로 재가입 후 적용될 수 있다.
- 앱 비활성화는 기존 동의를 철회한다. 재활성화는 ready 연결이나 동의를 새로 만들어 주지 않는다. 앱 삭제는 grant actions, grants, requested actions, redirect manifest와 application을 함께 지운다. 독립 등록된 PEP binding은 앱과 분리되어 있어 앱 삭제를 막지 않으며 PEP lifecycle에도 영향을 주지 않는다. first-party 앱의 조직 단위 상태 변경·삭제는 거절한다. 외부 IdP 클라이언트는 변경하지 않는다.
- 역할 삭제는 어떤 상태의 Binding이든 참조가 있으면 409다. 참조가 없을 때 `role_actions`, `roles`를 함께 제거한다. 조직 API는 전역 시스템 역할을 수정·삭제하지 않는다.
- 조직 관리자의 동의 철회는 row를 삭제하지 않고 `status`, `revoked_at`, `revoked_by_user_id`를 기록한다. 과거 Action 연결이 남아도 활성 동의가 아니므로 권한 판정에 사용되지 않는다.
- identity binding은 `applications.oauth_client_id`(Migration v14에서 `rauthy_client_id`에서 일반화)를 외부에서 할당한 검증 대상 client ID로 사용한다. 검증된 이름·종류·redirect manifest·상태와 조직 활성 여부·보안 변경 lease·전역 client ID 유일성(`idx_applications_oauth_client_id_unique`)을 트랜잭션으로 다시 검사한다. 이미 ready인 다른 연결로 교체하지 않는다. 기존 저장 데이터와 유일성 인덱스는 유지한다.

구조의 이유는 소속 재활성화가 과거 개인 위임을 자동 복구하지 않도록 하고, 사용자 권한과 앱 동의의 별도 철회 의미를 보존하기 위해서다. 참조된 실행기 앱이나 역할을 암묵적으로 지우지 않아서 운영 권한의 의도하지 않은 소실을 막는다. 검증과 저장 사이의 manifest 변경도 ready 상태로 승인하지 않으며, Grant의 권한 객체 삭제가 IdP 계정 관리로 번지지 않는다.

### Agreement 기간 비교와 초기 소유자 감사

Agreement의 새 생성·PUT·PATCH는 RFC3339 입력을 검증하고 UTC 소수점 이하 정확히 9자리의 고정 폭 문자열로 저장한다. 판정 시각도 같은 형식이며 시작·종료를 포함하는 비교를 수행한다. 별도 여유 시간은 없다. 기존 row는 일괄 이관하지 않으며 유효한 offset 표현을 포함한 비정규 기존 기간도 권한 판정에서는 거절한다. 권한 있는 grantor의 명시적 PATCH로 정규화한다. Binding 생성과 사용자·그룹·조직 주체의 모든 평가 경로가 같은 검사를 적용한다. null 경계는 무제한이며 다른 시각 필드의 저장 형식은 바꾸지 않는다.

조직 생성은 기존 operator provenance를 보존하기 위해 owner system-role binding을 audit mirror로 기록한다. 이 mirror는 membership을 대체하지 않으며 evaluator가 active owner membership과 정확한 organization scope를 확인하지 않으면 권한을 주지 않는다. demotion/removal 때 지우며, 그 밖의 role binding 감사 주체와 감사 컬럼 의미는 바꾸지 않는다.

구성원 제거 시 owner 외의 `membership_role`은 member로 내리고 status를 inactive로 남긴다. 앱 Action 집합의 조건부 변경 snapshot에는 `applications.id`, `organization_id`, `created_at`도 포함하여 삭제·재생성된 앱에 이전 ETag를 사용할 수 없도록 한다. 공개 응답 배열과 DB 컬럼 구성은 바꾸지 않는다.

### Agreement 분류의 의미

`agreements.agreement_type`은 필수 분류 메타데이터다. API의 `agreementType` 필드명과 TEXT 컬럼은 유지하며, 기존 `delegation`, `epc`, `om`, `distributor`, `dealer` 값은 변경하지 않는다. 생성·PUT·PATCH는 앞뒤 공백을 제거한 1–128자 UTF-8 문자열을 받으며 제어 문자는 거절한다. 분류는 대소문자를 구분하여 저장하고 별도 분류 레지스트리나 자동 권한 매핑을 만들지 않는다.

**릴레이션:** 분류 문자열은 다른 테이블의 키가 아니다. Agreement의 당사자 조직과 `role_bindings.agreement_id` 연결은 기존대로 유지한다. 권한 판정에는 Agreement의 존재, 활성 상태, 유효기간 및 Binding의 주체·자원·역할이 사용되며 분류값은 사용하지 않는다.

**구조의 이유:** 서비스의 업종별 분류를 Grant의 권한 의미에서 분리한다. 새로운 분류를 추가하거나 수정해도 권한을 새로 부여하거나 활성화하지 않는다. 기존 데이터의 재작성이나 물리 스키마 변경은 필요하지 않다.

### 조직 소유권 이전의 릴레이션과 구조의 이유

조직 owner는 `organization_memberships.membership_role=owner`인 활성 소속 관계의 집합이다. owner HTTP API는 active owner에 한해 노출되며 GET은 `organization.profile.read`, mutation은 `organization.permission.manage`를 요구한다. 이전 단일 owner API는 multi-owner 조직에서 409를 반환한다. owner membership은 해당 조직의 등록된 management action만 평가하며 플랫폼 wildcard나 application admission은 포함하지 않는다. legacy owner system-role binding은 비-owner에게 절대 authority를 주지 않으며 일반 binding API로 설정할 수 없다.

Owner mutation은 organization ETag snapshot, 대상의 active membership, active owner count와 actor 권한을 transaction 안에서 검사한다. Owner membership 자체만 소유권을 의미하며 system-owner role binding은 그 의미를 만들지 않는다. 일반 delegated role binding, group membership과 app consent는 owner demotion만으로 제거하지 않는다.

Owners GET ETag는 활성 owner membership의 정렬된 사용자 ID, membership ID와 갱신 시각을 포함한다. PUT/DELETE는 현재 ETag를 다시 검사하며, 마지막 활성 owner 제거는 409다. 다중 owner는 지원되고 legacy 단일 owner endpoint만 다중 owner에서 409를 반환한다. 새 테이블·컬럼·인덱스는 없다.

### 조직 없는 온보딩의 릴레이션과 구조의 이유

조직 없는 온보딩은 정확한 `POST /api/v1/me/ensure`, `GET /api/v1/me`, `GET /api/v1/orgs`, `POST /api/v1/orgs`의 관리 capability에만 적용한다. 설정된 활성·준비 완료 first-party/auto-approve 앱, 활성 앱 조직·Provider·enforcer, 앱에 명시적으로 등록한 Action과 검증된 외부 신원/client 연결이 모두 필요하다. 기존 비활성 사용자는 거절한다. `POST /api/v1/me/ensure`의 카탈로그 Action ID는 기존 권한 참조를 보존하기 위해 `user.materialize`로 유지한다.

외부에서 인증된 계정은 아직 Grant의 `users` 행이 아니며, `user_identities`가 외부 provider·issuer·collection·subject와 내부 `users.id`를 연결할 때만 내부 사용자로 취급한다. PDP, 일반 인증 조회와 `GET /api/v1/me`는 이 관계를 조회만 하며 consistency 수준과 관계없이 사용자·매핑을 만들거나 프로필을 갱신하지 않는다. 매핑이 없는 `GET /api/v1/me`은 `LOCAL_USER_NOT_PROVISIONED` 코드로 404를 반환한다. body 없는 Bearer `POST /api/v1/me/ensure`만 매핑과 내부 사용자를 생성할 수 있고, 기존 매핑에서는 프로필을 쓰지 않은 채 `{"userId":"..."}`만 반환한다. 이 분리는 물리 스키마 변경이나 migration이 아니라 인증 계정과 Grant 권한 주체의 관계 및 생성 경로를 명확히 하는 계약이다.

본인 조직 생성은 검증된 사용자 ID로 `organizations`, owner 소속과 기존 Grant owner Binding을 생성하고, 해당 조직 자원에 대한 `role-system-management-owner` 개인 Binding을 같은 트랜잭션에서 추가한다. 이 전역 역할은 `roles.organization_id=NULL`이며 조직 API로 수정하거나 삭제할 수 없다. `role-system-` ID는 조직 역할 생성에 사용할 수 없다. Action은 등록된 조직 관리 경로로 제한하며 필요한 정의가 없거나 전역 역할에 허용 범위 밖 Action이 있으면 생성 전체를 거절한다. 플랫폼 Action이나 다른 조직 자원은 부여하지 않는다.

관리 앱과 대상 조직을 분리하는 이유는 한 관리 앱을 통해 사용자가 본인이 속한 여러 조직을 관리할 수 있게 하기 위해서다. 정확한 조직 관리 capability에만 이 연결을 적용하며, 대상 조직 멤버십과 세부 Binding 판정은 생략하지 않는다. 기존 업무 앱의 일반적인 조직 일치 조건이나 데이터 Provider 권한을 완화하지 않는다. 새 테이블·컬럼 또는 외부 신원 canonical key 변경은 없다.

### Organization context and explicit orgless grants

`provider_http_capability_sets.canonical_json` now permits capability-level
`organizationContext` with the exact values `required` and `optional`. Omission
continues to serialize as omission and means required. Explicit policy is the
last typed capability field, after `responseAuthorization`; it participates in
both contract and generation digests. Only authorized capabilities can specify
it, including disabled entries. Optional scoped/response authorization is
rejected. An optional batch requires every referenced child, including both
upsert branches, to explicitly declare optional context.

**Relations:** `role_bindings.subject_organization_id=''` is reserved for explicit
operator-owned orgless grants to one local user. It has no `organizations.id`
relation; nonempty values retain the existing organization relation. The grant
must have no agreement and must refer to a global role, the exact provider,
resource type and resource ID. The role must contain the requested action.
Application action admission and active user/application/provider/application-owner
organization are checked independently. An absent request organization never
becomes the application's owning organization. There is no membership, group,
hierarchy, wildcard, or agreement fallback for these grants. A supplied request
organization uses the existing tenant authorization evaluator, including consent.

**Reason for the structure:** Optional context only admits evaluation; it grants
no action. Existing normalized roles and bindings express explicit authorization
without a second permission store. Orgless bindings act as an operator's direct
user entitlement plus application admission; tenant consent records are scoped to
nonempty organizations and are not borrowed into this mode. The master-key-only
`PUT /ops/orgless-bindings/{bindingId}` accepts `subjectId`, `providerId`,
`resourceType`, `resourceId`, `actionId`, and `state` (`active` or `disabled`).
It atomically creates/reuses a reserved global `role-system-orgless-<action hash>`
role containing exactly that action and creates/replaces the orgless binding.
It refuses to overwrite an ordinary tenant binding. Tenant binding APIs cannot
create an empty subject organization; tenant role APIs cannot create or mutate
the reserved global role. Disable an existing orgless binding using the same
operator API and its exact subject/provider/resource/action tuple. Revocation is
idempotent and does not require an active user, provider, organization or a
remaining/grantable action. Resource IDs are bounded exact UTF-8 values rather
than identifier-name tokens, preserving supported brace and URN UUID forms.
No table, column, or physical schema migration is introduced. Existing snapshot
inventory and schema digests remain unchanged; role/binding rows are already
included in backup and restore.

Grant's four trusted management self-service capabilities explicitly declare
optional context at capability version 2. Their separate domain policy admits a
verified external identity before local materialization, only through the
configured active first-party auto-approved management app and an admitted
self-service action. The PDP remains read-only. This exception never changes
transport policy or supplies an application organization to an absent request.
Platform and tenant management protections remain separate Grant domain checks.

### Explicit owner custom-action eligibility and admission

**Relations:** `actions.grantable_to_applications` remains eligibility only.
An active owner with `organization.permission.manage` may explicitly change it
for their own organization-hashed custom namespace within each active provider.
The reserved code is `custom.org-<sha256-of-org-id>.<feature>.<definition-id>.<operation>`;
the owner API ID is `<providerId>.<code>`, preserving existing Operable IDs.
Provider identity and canonical ID are checked alongside the organization prefix;
ordinary shared/built-in actions remain outside owner mutation authority. Creation defaults
to false. No role, binding, `application_actions`, `application_grants`, or
`application_grant_actions` row is created by the flag change. Both public
application action admission write paths enforce that an organization custom action's
namespace matches `applications.organization_id`, inside the write transaction.
No table, column, index, or physical migration is added.

**Reason for the structure:** A globally stored eligibility flag must not permit
another organization to admit an organization's custom action. Existing action
snapshot CAS and transaction authority guards serialize explicit owner changes;
owner disable rejects while admission/consent-action references remain and
requires explicit scope removal first. The separate master catalog mutation
contract retains its existing cascade behavior. See
[custom-action-application-admission.md](custom-action-application-admission.md)
for the public workflow and compatibility details.

Public provider-action candidates also enforce this organization namespace for
`custom.org-*` actions across providers even when globally eligible, keeping candidate reads
consistent with application admission. Authorized owners may additionally see
their own ineligible custom actions; owners with only application-management
permission retain the eligible-only view. Global admin catalog reads are
unchanged. Legacy role-action selection and existing foreign references retain
their separate behavior described in the admission document.
The broader legacy Operable `custom.*` isolation remains in effect; other
providers' ordinary shared codes (including `custom.shared`) retain their prior
eligibility behavior. No physical schema migration or rewrite of existing IDs is made.

## 작업 단위 위임 (v0.14.0)

[추가 DDL](../internal/grant/store_schema_delegation.sql)은 기존 migration을 바꾸지 않고 마지막에 적용한다.
논리 snapshot 대상은 31개에서 33개로 늘었다. 새 digest 기준이며 이전 gRPC schema snapshot의 변환은 지원하지 않는다.

- `delegation_clients`: master가 신뢰한 issuer의 전용 client_id를 조직·앱·provider·audience에 고정한다. id는 서버 생성 불변 등록 식별자다. (issuer,client_id,provider_id) unique 및 철회 tombstone으로 삭제한 ID 재사용을 막는다. 앱 삭제 시 등록도 철회한다. `GET /api/v1/admin/delegation-clients` (`master` 키 전용, `limit` 최대 200건 및 `afterId` 키셋 페이지네이션 지원)로 등록 목록과 철회 여부를 조회할 수 있다.
- `task_delegations`: id는 임의 참조이며 bearer가 아니다. registration_id → delegation_clients.id, grant_id → application_grants.id, user_id와 organization_id는 원사용자와 조직을 결합한다. permissions는 정확한 action/resource 객체 배열(JSON), expires_at은 Unix 초다. revoked=1은 비가역이다. 동의 철회 또는 동의 action 행 삭제 시 해당 동의의 작업 전체를 무효화한다. 전체교체로 같은 action을 다시 넣어도 과거 위임을 복구하지 않는다. `GET /api/v1/orgs/{organizationId}/delegations` (인증 사용자 본인·소속 조직 범위, `idx_task_delegations_user_org_expires` 기반, `limit` 최대 200건 및 `cursor=<expiresAtUnix>:<delegationId>` 키셋 페이지네이션 지원)로 위임 목록과 만료·철회 상태를 조회할 수 있다.
- 기존 앱 허용 목록·명시적 동의·RBAC를 실행 시 다시 조회한다. 참조만으로 권한이 생기지 않도록 독립 권한 복사본 대신 현재 관계와 교집합을 사용한다. 과거 백업 복원은 이후 철회를 되돌릴 수 있으므로 위임을 끄고 등록·철회를 재검토한다.

Grant v0.13.3의 V7 백업은 기존 gRPC 카탈로그와 PEP 정책을 그대로 검증하고 복원한다.
V8에서 추가한 두 위임 테이블은 V7 백업 복원 직후 비어 있어야 한다.

## Provider 단위 CQRS 권한 투영 테이블 (Rhiza `pkg/partition`)

[추가 DDL](../internal/grant/store_schema_projection.sql)은 Rhiza `v0.57.0`의 [페이지 전송](partition-pagination.md) 기반 파셜 러너가 provider 단위로 권한 읽기 모델만 복제할 수 있도록 추가한다.

- **테이블**: `provider_authz_projection`
- **V16 원본 인덱스**: [마이그레이션](../internal/grant/store_schema.go)은 v0.29.0의 V1~V15 원장과 테이블 구조를 그대로 두고 다음 세 인덱스를 추가한다. 최초 기동 시 기존 행을 읽고 인덱스를 구축할 시간과 디스크 여유가 필요하다. 이 작업은 구형 투영의 revision을 생성하지 않는다.
  - `idx_pap_kind_partition_role (entry_kind, partition_id, application_id)`: 변경 감시기의 제공자 상태 조회와 계약 철회 시 같은 제공자·역할에 남은 바인딩 확인에 공용으로 사용한다.
  - `idx_pap_agreement (json_extract(payload_json, '$.agreementId'), partition_id, entry_key) WHERE entry_kind='role_binding'`: 원본에서 삭제된 바인딩도 계약으로 직접 찾는다. 기존 바인딩의 JSON이 손상된 경우 인덱스 생성이 실패할 수 있다.
  - `idx_role_bindings_active_agreement (agreement_id, provider_id, role_id, id) WHERE state='active'`: 원본 `role_bindings`의 활성 바인딩과 재활성화할 역할을 계약별로 찾는다.
- **주요 컬럼**:
  - `partition_id` (`TEXT NOT NULL`): `provider_id` 값이며, `partition.ManagedSourceWithLimits`가 `WHERE partition_id COLLATE BINARY = ? ORDER BY rowid` 조건으로 파티션을 분리하는 기준 키다.
  - `entry_key` (`TEXT NOT NULL`): 파티션 내부의 결정론적 복합 키. `PRIMARY KEY (partition_id, entry_key)`로 중복을 방지한다.
  - `entry_kind` (`TEXT NOT NULL`): `provider_status`, `action`, `user_identity`, `org_status`, `org_membership`, `group_membership`, `role_binding`, `role_action`, `http_capability_active`, `grpc_capability_active`, `pep_client` 투영 행 유형을 사용한다.
  - `organization_id`, `subject_type`, `subject_id`, `application_id`, `action_id`, `resource_type`, `resource_id`, `allow`, `valid_from`, `valid_until`, `payload_json`: 권한 평가에 필요한 정규화된 필드.
- **릴레이션**:
  - 쓰기 원본(`service_providers`, `actions`, `user_identities`, `users`, `organizations`, `organization_memberships`, `groups`, `group_memberships`, `agreements`, `role_bindings`, `role_actions`, `provider_http_capability_active`, `provider_http_capability_sets`, `provider_grpc_capability_active`, `provider_grpc_capability_sets`, `provider_pep_clients`)에 대한 논리적 읽기 전용 투영이다.
  - `provider_status` 행(`entry_key='provider:' || partition_id`)의 `payload_json`에 `$.revision` 문자열을 저장한다. 제공자별 투영 버전의 일치 여부만 비교한다. 증가 순번, `AppliedSlot`, PEP의 `policyRevision`이 아니다. `Store.RefreshProviderAuthzProjection`은 단일 트랜잭션에서 해당 파티션을 재구축할 때마다 새 값을 기록한다.
  - [계약 변경](../internal/grant/partition_projection_agreement.go)은 계약 생성, 상태·시작·종료 값이 바뀐 PUT, 해당 필드를 지정한 PATCH에서 원본의 활성 바인딩 키와 투영에 남은 해당 계약의 바인딩 키를 합친다. 따라서 원본 삭제·비활성화 뒤 갱신에 실패한 행도 정리 대상이다. 부분 표현식 인덱스에서 `$.agreementId`를 추출해 비교하므로 JSON 이스케이프가 있는 값도 일치한다.
  - 같은 트랜잭션에서 해당 제공자의 revision을 바꾸고, 삭제할 키 집합을 기준으로 남는 바인딩이 없는 역할의 동작만 제거한 뒤 대상 바인딩을 삭제한다. 임시 표시를 위해 각 행과 인덱스를 다시 쓰지 않는다. 활성 계약일 때만 유효한 바인딩과 동작을 다시 채운다. 빈 파티션을 초기화하거나 기존 투영 전체를 검증하는 절차는 아니므로 업그레이드 시 전체 재구축을 생략하면 안 된다.
  - `role_binding` 투영 행은 `role_bindings.state = 'active'`이며 조직이 활성(`organizations.inactivated_at IS NULL`)이고, `subject_type = 'user'`인 경우 사용자(`users.active = 1`)와 조직 소속(`organization_memberships.status = 'active'`)이 모두 활성인 행만 포함하며, `agreement_id`가 있는 경우 `agreements.status = 'active'`인 행만 포함하고 `starts_at`/`ends_at`을 `valid_from`/`valid_until`에 복사한다.
  - `role_binding`은 바인딩당 한 행, `role_action`은 투영된 역할과 해당 제공자의 동작 쌍당 한 행이다. 두 종류에서만 `application_id`를 역할 ID로 사용한다. 같은 `partition_id`와 역할 ID로 연결된 두 행 모두 `allow=1`이어야 하며 동작은 `role_action.action_id`로 확인한다.
  - 비어 있지 않은 파티션은 `provider_status.subject_type=normalized_v2`와 유효한 revision이 필요하며 구형 `role_grant`가 섞이면 거부한다. 기존 `normalized_v2` 표지만으로는 부족하다. [업그레이드 후 재구축 및 동기화](partition-pagination.md#rollout-and-incident-checks)가 필요하다.
  - 일반·guarded partition learner는 동기화로 생성하는 메모리·파일 기반 로컬 SQLite 뷰에 다음 세 인덱스를 구성한다. 원본 DB의 인덱스는 바뀌지 않는다.
    - `idx_pap_role_action (entry_kind, partition_id, action_id, application_id, allow)`: 바인딩의 역할이 요청 동작을 허용하는지 확인한다.
    - `idx_pap_member (entry_kind, partition_id, subject_id, organization_id, subject_type)`: 주체별 멤버십을 찾고 그룹 바인딩이 사용자에게 적용되는지 확인한다.
    - `idx_pap_resource_check (entry_kind, partition_id, organization_id, resource_type, resource_id, application_id)`: 역방향 스코프 조회는 앞 네 열로 후보 바인딩을 좁힐 수 있다. 단건·배치 검증은 역할 키를 몰라도 `resource_id`까지 검색할 수 있다. 스코프 전용 커버링 인덱스는 없다.
  - Partition learner의 `user` 모드 gRPC PDP, 인프로세스 스코프·응답 검증, HTTP 카탈로그와 `POST /partition/check`는 [설치된 로컬 뷰](partition-pagination.md#local-decisions-and-freshness)만 사용한다. 한 판정에서 출처·슬롯·revision이 바뀌면 부분 결과를 버린다. `application` 모드와 관리 쓰기는 voter에서 처리한다.
- **구조의 이유**:
  - 계약 변경과 원본 투영 갱신은 같은 트랜잭션이지만 learner 반영은 [비동기 알림](partition-pagination.md#targeted-voter-wakeups)과 동기화에 따른다. 쓰기 성공은 learner 적용을 뜻하지 않으며 그 뒤에도 이전 허용이 관측될 수 있다. revision은 로컬 뷰 구분과 변경 감지에 사용하며 철회 완료를 증명하는 워터마크가 아니다.
  - 기존 passive learner는 전체 DB 복제, 오브젝트 스토리지 자격 증명, voter `/read-fence` 호출 및 자체 `syncReplica` 루프가 필요했다.
  - `provider_authz_projection`과 Rhiza `pkg/partitionclient`을 사용하면 learner가 해당 provider 파티션만 인메모리 SQLite 투영으로 유지하므로, 무투표·무저장소·무WAL 구조로 읽기 경로를 단순화하고 provider 간 격리를 강화할 수 있다.
  - `provider_authz_projection`은 V8 논리 snapshot 대상(33개 테이블)의 digest 검증 범위에 포함되지 않는 별도 파생 투영 테이블이며, 복원 후 `POST /ops/partition/refresh`로 재구축한다.
