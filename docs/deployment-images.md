# Grant 배포 이미지 및 구성 사용 방법 (`v0.19.0`+)

Grant는 `Rhiza v0.50.1`의 긍정형 빌드 태그(`s3`, `gcs`, `azure`), `OpenLearner` peer-only 모드, 경량 `pkg/partitionclient`(파일 기반 뷰 DB `SetDataDir` 포함)를 사용해 **2개 GHCR 패키지, 6개 태그**로 이미지를 제공합니다.

## 1. 제공 이미지 구성

| 이미지:태그 | 빌드 타깃 | Go 빌드 태그 | Stripped 바이너리 | 용도 |
| --- | --- | --- | ---: | --- |
| `ghcr.io/mrchypark/grant:<ver>` | `grant` | *(없음)* | `47M` | 오브젝트 스토리지 없는 기본 voter (로컬/테스트) |
| `ghcr.io/mrchypark/grant:<ver>-s3` | `grant` | `s3` | `53M` | S3 / MinIO / VersityGW 기반 voter |
| `ghcr.io/mrchypark/grant:<ver>-az` | `grant` | `azure` | `56M` | Azure Blob 기반 voter |
| `ghcr.io/mrchypark/grant:<ver>-gcs` | `grant` | `gcs` | `69M` | GCS 기반 voter |
| `ghcr.io/mrchypark/grant-learner:<ver>` | `grant-learner` | *(없음)* | `33M` | peer-only 전체 읽기 복제본 (`GRANT_RUNTIME_MODE=replica`) |
| `ghcr.io/mrchypark/grant-learner:<ver>-s3` | `grant-learner` | `s3` | `39M` | S3 / MinIO / VersityGW 체크포인트 지원 읽기 복제본 |
| `ghcr.io/mrchypark/grant-learner:<ver>-az` | `grant-learner` | `azure` | `42M` | Azure Blob 체크포인트 지원 읽기 복제본 |
| `ghcr.io/mrchypark/grant-learner:<ver>-gcs` | `grant-learner` | `gcs` | `55M` | GCS 체크포인트 지원 읽기 복제본 |
| `ghcr.io/mrchypark/grant-learner:<ver>-partition` | `grant-partition-learner` | *(없음)* | `19M` | 단일 provider 경량 파티션 learner (HTTP 롱폴링 + gRPC PDP) |

- 기본 빌드(태그 없음)에는 클라우드 오브젝트 스토리지 SDK가 포함되지 않습니다.
- `managedPartitionSource`(Rhiza Operator 관리 voter의 `/partition` 피드)는 클라우드 태그(`s3`, `gcs`, `azure`)가 포함된 `grant` 이미지에서만 활성화됩니다. `GRANT_PARTITION_PROVIDER`/`GRANT_PARTITION_TOKEN`이 설정된 상태에서 핸들러 생성이 실패하면 기동 시 즉시 오류로 종료합니다.

## 2. Voter (`grant`) + `/partition` 피드 노출

단일 provider의 `provider_authz_projection`을 파티션 learner에게 제공하려면 voter에 아래 환경 변수를 설정합니다.

```sh
GRANT_BIND_ADDR=0.0.0.0:8080
GRANT_DATA_DIR=/var/lib/grant/rhiza
GRANT_BACKUP_DIR=/var/lib/grant/backups
GRANT_RUNTIME_MODE=embedded
GRANT_MASTER_KEY=<master-key>
GRANT_APP_AUTH_KEY=<app-auth-key>
GRANT_JWT_JWKS_URL=https://idp.example.com/oidc/jwks.json
GRANT_JWT_ISSUER=https://idp.example.com
GRANT_JWT_AUDIENCE=grant
GRANT_HTTP_CAPABILITY_PEP_CLIENT_ID=pep-items

# /partition 피드 활성화 (단일 provider, 토큰 32바이트 이상)
GRANT_PARTITION_PROVIDER=items
GRANT_PARTITION_TOKEN=<32-byte-or-longer-partition-token>

# 또는 여러 provider를 단일 voter에서 동시에 서빙 (위 두 변수와 동시 사용 불가)
# GRANT_PARTITION_PROVIDERS_JSON='{"operable":"<tok1-32+>","compos":"<tok2-32+>","yeoul":"<tok3-32+>"}'
```

- `GET /partition`은 `Authorization: Bearer <token>`으로 보호되며 `since=<slot>&wait=<ms>` 롱폴링, `ETag/304`, `s2` 압축, `singleflight`를 지원합니다. 여러 provider를 등록할 경우 각 토큰은 서로 달라야 하며(`>= 32`바이트), 다른 provider의 `?partition=` 요청은 `403`으로 거부됩니다.
- `POST /ops/partition/refresh` (`X-Grant-Master-Key`)로 등록된 전체 provider 투영을 재구축하거나, `?providerId=<id>`로 특정 provider만 재구축할 수 있습니다.
- `grant-management` 플랫폼 provider는 파티션 피드 대상으로 지정할 수 없습니다.

## 3. Replica Learner (`grant-learner:<ver>`, `-s3`, `-gcs`, `-az`)

클러스터 전체 데이터를 동기화해 읽기 전용 HTTP/gRPC PDP로 제공합니다. 기본 태그는 peer-only(`ObjStore*` 미사용)이며, 오브젝트 스토리지 체크포인트·아카이브가 필요할 때는 `-s3` / `-gcs` / `-az` 태그를 사용합니다. (빌드 태그에 없는 provider를 지정하면 Rhiza가 기동 시 즉시 오류로 거부합니다.)

```sh
GRANT_RUNTIME_MODE=replica
GRANT_BIND_ADDR=0.0.0.0:8080
GRANT_DATA_DIR=/var/lib/grant/rhiza
GRANT_APP_AUTH_KEY=<app-auth-key>
GRANT_PDP_GRPC_LISTEN_ADDR=0.0.0.0:9090
GRANT_PDP_GRPC_TLS_CERT_FILE=/etc/grant/tls.crt
GRANT_PDP_GRPC_TLS_KEY_FILE=/etc/grant/tls.key
```

## 4. Partition Learner (`grant-learner:<ver>-partition`)

단일 provider의 권한 투영만 HTTP 롱폴링으로 동기화해 voter 호출 없이 로컬 판정합니다.

```sh
GRANT_BIND_ADDR=127.0.0.1:8080
GRANT_PDP_GRPC_LISTEN_ADDR=127.0.0.1:9090

# Voter /partition 피드 연결 (기본은 비-루프백 https:// 필수)
GRANT_PARTITION_ENDPOINT=https://grant-voter.internal:8080/partition
# 클러스터 내부 평문 http://를 명시적으로 허용할 때만 설정 (기본 false)
# GRANT_PARTITION_ALLOW_INSECURE_HTTP=true
GRANT_PARTITION_PROVIDER=items
GRANT_PARTITION_TOKEN=<32-byte-or-longer-partition-token>

# 동기화 및 신선도 가드 (refresh + longPollWait < maxStaleness)
GRANT_PARTITION_REFRESH_INTERVAL=2s
GRANT_PARTITION_LONG_POLL_WAIT=15s
GRANT_PARTITION_MAX_STALENESS=45s

# 선택: 파일 기반 SQLite 뷰 DB 경로 (비우면 :memory:)
GRANT_PARTITION_DATA_DIR=/var/lib/grant/partition-view

# HTTP 카탈로그 / gRPC PDP 인증 및 JWT 검증
GRANT_APP_AUTH_KEY=<app-auth-key>
GRANT_HTTP_CAPABILITY_PEP_CLIENT_ID=pep-items
GRANT_JWT_JWKS_URL=https://idp.example.com/oidc/jwks.json
GRANT_JWT_ISSUER=https://idp.example.com
GRANT_JWT_AUDIENCE=grant
```

### 엔드포인트
- `GET /healthz`: 프로세스 상태
- `GET /readyz`: `AppliedSlot > 0`이고 `maxStaleness` 이내일 때 `200`
- `GET /partition/status`, `POST /partition/sync`: `X-Grant-App-Auth-Key` 인증
- `GET /api/v2/http-capabilities/catalog/{providerId}`: `X-Grant-App-Auth-Key` 인증, 담당 provider 불일치 시 `403`
- `POST /partition/check`: `X-Grant-App-Auth-Key` 인증, coarse 투영 조회 (`local`/`linearizable`)
- gRPC `PolicyDecisionPoint` (`GRANT_PDP_GRPC_LISTEN_ADDR` 지정 시): `user` 모드 전용 (`application` 모드는 voter에서 처리)

### `GRANT_PARTITION_DATA_DIR` 운영 전제
- **러너당 단일 호스트(전용 디렉터리)**를 전제합니다. 기동 시 디렉터리 내 잔여 `partition-view-*.db*` 파일을 삭제하므로, 같은 디렉터리를 여러 learner가 공유하면 안 됩니다.
- `Rhiza SetDataDir`는 SQLite 뷰 DB 파일만 디스크로 옮깁니다. 스냅샷 원본 행(`view.Rows`, `view.kv`)과 SQLite `temp_store=MEMORY` 임시 영역은 계속 프로세스 메모리에 유지됩니다.
- 정상 종료(`SIGTERM`) 또는 스냅샷 교체 시 이전 `partition-view-*.db*` 파일은 자동으로 삭제됩니다.

## 5. Exposure `v0.7.0` 연동 (gRPC 전용)

```sh
EXPOSURE_PROXY_ENABLED=true
EXPOSURE_GRANT_GRPC_TARGET=127.0.0.1:9090
EXPOSURE_PROVIDER_AUTHORIZATION_MODE=forward-user
EXPOSURE_PROVIDER_ID=items
EXPOSURE_PEP_CLIENT_ID=pep-items
EXPOSURE_PROVIDER_ORIGIN=http://upstream.internal:8000
EXPOSURE_EXPECTED_CATALOG_DIGEST=<sha256:...>
EXPOSURE_GRANT_APP_AUTH_KEY=<app-auth-key>
EXPOSURE_AUTHN_LIMITER_KEY=<limiter-key>
```

비-루프백 gRPC 연결에서는 `GRANT_PDP_GRPC_TLS_CERT_FILE`/`KEY_FILE`과 `EXPOSURE_GRANT_GRPC_CA_FILE`/`SERVER_NAME`으로 TLS를 활성화합니다.

## 6. 검증 체크리스트

1. `grant-learner` 패키지를 GHCR에 처음 발행하면 기본 공개 범위가 `private`이므로, 최초 1회 GitHub UI에서 `public`으로 전환합니다.
2. voter 기동 후 `/ops/partition/refresh` 또는 초기 변경 커밋으로 `provider_authz_projection`을 채운 뒤 learner `/readyz`가 `200`인지 확인합니다.
3. 바인딩 회수 시 `NotifyHint` 롱폴링으로 `GRANT_PARTITION_REFRESH_INTERVAL`보다 훨씬 짧은 수 ms~수십 ms 안에 Exposure가 `403`으로 전환되는지 확인합니다.
