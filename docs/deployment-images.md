# Grant 배포 이미지 및 구성 사용 방법 (`v0.19.0`+)

Grant는 `Rhiza v0.56.0`의 긍정형 빌드 태그(`s3`, `gcs`, `azure`), `OpenLearner` peer-only 모드, [분할 전송](partition-pagination.md)용 `pkg/partition`과 로컬 뷰용 `pkg/partitionclient`(파일 기반 뷰 DB `SetDataDir` 포함)를 사용해 **2개 GHCR 패키지, 9개 태그**로 이미지를 제공합니다.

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

**JWT 대상 설정:** `GRANT_JWT_AUDIENCE`에 허용할 값을 쉼표로 구분해 지정합니다(예: `grant,grant-api`). 각 설정값의 앞뒤 공백은 제거하며 빈 항목은 허용하지 않습니다. JWT의 `aud`와 정확히 일치하는 값이 없으면 거부하고, 여러 개면 설정 순서상 첫 일치값을 `TokenAudience`에 기록합니다. JWT 검증 캐시 키에는 목록 전체와 순서가 반영됩니다.

관리 API에도 같은 목록이 적용되므로 하나의 신뢰 경계에 속한 대상만 등록하세요. MCP 토큰을 하위 서비스에 그대로 전달하지 마세요. 위임 토큰은 별도로 등록한 단일 대상과 일치해야 합니다.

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

# 권장: Kubernetes Secret 파일 마운트로 무중단 핫리로드 (위 변수들과 동시 사용 불가)
# GRANT_PARTITION_PROVIDERS_FILE=/etc/grant/partition-tokens.json
```

- `GRANT_PARTITION_PROVIDERS_FILE`을 사용하면 2초 주기로 파일 내용의 SHA-256 해시를 확인하므로, Kubernetes Secret의 `..data` 심볼릭 링크 교체(레이지 마운트)를 안정적으로 감지해 **voter 재시작 없이** provider 추가·토큰 회전을 반영합니다.
- 잘못된 JSON이나 중복 토큰이 감지되면 경고 로그만 남기고 **이전 정상 설정을 그대로 유지**합니다.
- `GET /partition`은 `Authorization: Bearer <token>`으로 보호되며 `since=<slot>&wait=<ms>` 롱폴링, `ETag/304`, `s2` 압축, `singleflight`를 지원합니다. 여러 provider를 등록할 경우 각 토큰은 서로 달라야 하며(`>= 32`바이트), 다른 provider의 `?partition=` 요청은 `403`으로 거부됩니다.
- `POST /ops/partition/refresh` (`X-Grant-Master-Key`)로 등록된 전체 provider 투영을 재구축하거나, `?providerId=<id>`로 특정 provider만 재구축할 수 있습니다.
- `grant-management` 플랫폼 provider는 파티션 피드 대상으로 지정할 수 없습니다.

### Kubernetes Secret 마운트 및 핫리로드 (`GRANT_PARTITION_PROVIDERS_FILE`)

voter를 재시작하지 않고 provider를 추가하거나 토큰을 회전하려면 `GRANT_PARTITION_PROVIDERS_FILE`로 Secret 파일을 마운트하는 방식을 권장합니다.

#### 1) Secret 생성
`partition-tokens.json` 키에 provider별 고유 토큰(32바이트 이상)을 JSON 맵으로 넣습니다.

```sh
kubectl -n operable create secret generic grant-partition-tokens \
  --from-literal=partition-tokens.json='{
    "operable": "<tok1-32bytes-or-more>",
    "compos": "<tok2-32bytes-or-more>",
    "yeoul": "<tok3-32bytes-or-more>"
  }'
```

#### 2) 디렉터리 마운트 (중요: `subPath` 사용 금지)

```yaml
env:
  - name: GRANT_PARTITION_PROVIDERS_FILE
    value: /etc/grant/partition-tokens.json
volumeMounts:
  - name: partition-tokens
    mountPath: /etc/grant
    readOnly: true
volumes:
  - name: partition-tokens
    secret:
      secretName: grant-partition-tokens
```

> **주의:** `volumeMounts.subPath`를 사용하면 Kubernetes kubelet이 Secret 변경분을 컨테이너에 반영하지 않습니다. 반드시 위처럼 **디렉터리 전체(`/etc/grant`)를 마운트**해야 합니다.

#### 3) 핫리로드 동작 방식
- voter는 **2초 주기**로 `GRANT_PARTITION_PROVIDERS_FILE` 파일 내용의 **SHA-256 해시**를 확인합니다.
- Kubernetes가 Secret 업데이트를 볼륨의 `..data` 심볼릭 링크로 원자 교체(lazy mount)하면 해시 변화로 즉시 감지합니다.
- 검증(비어 있지 않음, `grant-management` 제외, 토큰 32바이트 이상, 토큰 중복 없음)을 통과하면 `atomic.Pointer`로 활성 토큰 맵을 **무중단 교체**하고, 새로 추가된 provider는 `RefreshProviderAuthzProjection`으로 초기 투영을 자동 시딩합니다.
- 파일 읽기 실패·잘못된 JSON·검증 오류가 발생하면 경고 로그만 남기고 **이전 정상 설정을 그대로 유지**합니다.

#### 4) provider 추가 / 토큰 회전 절차
- **provider 추가**: Secret의 `partition-tokens.json`에 새 provider와 고유 토큰을 추가합니다. voter 재시작 없이 수십 초(kubelet 동기화 지연 + 최대 2초) 안에 반영되며, 새 `partition-learner`를 해당 토큰으로 띄우면 됩니다.
- **토큰 회전**: Secret의 해당 provider 토큰을 새 값으로 갱신하고, 해당 `partition-learner`의 Secret도 갱신해 learner만 재시작합니다. (무중단이 필요하면 voter에서 먼저 반영된 뒤 learner를 롤링 재시작합니다.)
- **반영 확인**: voter 로그의 `partition providers file reloaded` 메시지와 `POST /ops/partition/refresh?providerId=<id>` 응답으로 확인합니다.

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

일반·guarded 파티션 learner 모두 [동기화된 로컬 뷰](partition-pagination.md#local-decisions-and-freshness)에서 인가합니다. 판정 중 voter 조회나 피드 대기는 없습니다. 쓰기가 성공해도 learner가 새 뷰를 설치하기 전까지 이전 허용이 관측될 수 있습니다. 피드와 인증 키 갱신에 필요한 네트워크는 별도로 운영합니다.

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
# 선택: 상위 voter의 Rhiza 세대(lineage) 교체 시 자동 cold-resync 여부 (기본 true; guarded 모드에서는 true 지정 불가)
# GRANT_PARTITION_AUTO_REBASELINE=true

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
- `GET /readyz`: SDK가 준비 상태이고 `AppliedSlot > 0`이며 설치된 뷰가 최신성 조건을 충족하면 `200`입니다. 특정 철회가 반영됐다는 의미는 아닙니다. 기본 45초는 마지막 동기화 이후의 허용 시간입니다. 통신 실패로 이 시간이 갱신되지는 않습니다.
- `GET /partition/status`, `POST /partition/sync`, `POST /partition/rebaseline`: `X-Grant-App-Auth-Key` 인증 (`POST /partition/rebaseline`은 빈 본문으로 로컬 뷰·피드 커서를 폐기하고 슬롯 0부터 cold-resync 수행; guarded 모드에서는 `403`)
- `GET /partition/metrics/batch-check-provider-user`: 같은 앱 키로 인증하는 JSON 누적 카운터. 키가 없거나 틀리면 `401`, 서버에 키가 설정되지 않았으면 `503`입니다. 응답은 `Cache-Control: no-store`입니다.
- `GET /api/v2/http-capabilities/catalog/{providerId}`: `X-Grant-App-Auth-Key` 인증, 담당 provider 불일치 시 `403`
- `POST /partition/check`: `X-Grant-App-Auth-Key` 인증. 본문의 `consistency`는 생략·빈 문자열·`local`만 허용합니다. 명시한 `linearizable`은 `400`이며 로컬로 낮춰 처리하지 않습니다. HTTP 카탈로그의 `consistency` 쿼리도 동일하며 중복 지정은 거부합니다.
- gRPC `PolicyDecisionPoint` (`GRANT_PDP_GRPC_LISTEN_ADDR` 지정 시): `user` 모드 전용 (`application` 모드는 voter에서 처리)

### 배치 판정 가용성 확인

같은 learner 프로세스에서 부하 전후에 메트릭을 읽고 `epoch`가 같을 때만 차이를 계산하세요. 읽어도 초기화되지 않습니다. 동시 요청 중에는 항목별 집계 시점이 다르므로 정확한 비교는 진행 중인 요청이 끝난 뒤에 합니다.

| 필드 | 해석 |
|---|---|
| `entered`, `evaluationStarted`, `completed` | gRPC `BatchCheckProviderUser` 핸들러 진입, 입력 검증 후 서비스 평가 시작, 정상 또는 오류 반환 횟수입니다. 개별 권한 항목 수가 아닙니다. |
| `canceledAtEntry`, `deadlineAtEntry` | 진입 시 이미 취소됐거나 기한이 지난 호출입니다. 실행 중 취소까지 합친 수치가 아닙니다. |
| `outcomes` | 핸들러가 반환한 gRPC 코드별 횟수입니다. `OK`에는 정책상 거부도 포함되며 클라이언트 수신을 증명하지 않습니다. |
| `unavailableCauses` | `Unavailable`의 원인별 내역입니다. `projection_stale`은 마지막 동기화와 사용 가능한 뷰, `projection_changed`는 판정 중 뷰 교체, `batch_query`는 로컬 SQL을 확인하세요. 미분류 오류는 `other`입니다. |

[철회 관측 A/B/C](partition-pagination.md#measuring-revocation): A는 클라이언트에서 받은 결과와 지연, B는 같은 시간대의 서버 RPC 카운터 차이입니다. 고빈도 C는 철회 대상과 대조군을 별도로 반복 조회합니다. HTTP `/partition/check`는 B에 집계되지 않습니다. gRPC로 C를 측정하면 그 호출도 B에 포함됩니다. 서버 카운터만으로 전파 지연이나 클라이언트에서 900ms 이내에 받은 응답 비율을 계산할 수 없습니다.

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
2. 기존 판정 트래픽을 분리하고 모든 쓰기 voter를 먼저 교체합니다. `POST /ops/partition/refresh?providerId=<id>`로 투영을 재구축한 뒤 새 learner를 동기화합니다. `/readyz` 성공만으로는 부족합니다. 실제 허용·거부 요청을 모두 확인하세요.
3. 격리된 시험에서 유일한 권한 근거인 계약을 종료하고 각 learner를 병렬 관측합니다. 쓰기 성공 후 마지막 허용과 최초 명시적 거부(`200`, `allowed:false`), 이후 재허용을 기록합니다. `503`·시간 초과는 거부가 아닙니다. 자동 전파 측정 중에는 수동 동기화나 투영 재구축을 하지 않습니다. 쓰기는 learner 적용 확인을 기다리지 않으며 전파 시간은 보장값이 아닙니다.
