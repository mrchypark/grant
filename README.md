# grant

[Task delegation v0.14.0](docs/task-delegation.md) — optional RFC 7662 service authorization.

`grant`는 조직, 애플리케이션, 서비스 provider와 resource scope에 대한 권한을 관리하는 Go 서비스다. 저장소는 Rhiza v0.54.2의 native Go API를 사용하며 cgo를 사용하지 않는다. 외부 사용자 토큰 검증은 표준 OIDC JWT/JWKS(RS256·ES256·EdDSA) 로컬 서명 검증으로 처리한다.

배포 이미지 구성(`grant` / `-s3` / `-gcs` / `-az`, `grant-learner`, `grant-learner:<ver>-partition`), `GRANT_PARTITION_DATA_DIR`, Exposure gRPC 연동 방법은 [배포 이미지 및 구성 사용 방법](docs/deployment-images.md)을 따른다.

> **Grant v0.16.0은 새 클러스터 전용:** 기존 데이터는 보존하고 새 클러스터·피어 신원, 빈 데이터 디렉터리, 미사용 아카이브 경로로 시작한다. 기존 물리 저장소·WAL·아카이브 재사용, 버전이 다른 피어 혼용, 롤링 업그레이드는 지원하지 않는다. 버전 간 마이그레이션은 검증하지 않았다.

For one retained-PVC Local instance with application-owned Open/Close init, see
[the standalone guide](docs/single-node.md). The overlay targets the forthcoming
`ghcr.io/mrchypark/grant:v0.4.1` image with Rhiza v0.21.2. Verify image publication
before using this tag.

`organizations.id`가 tenant의 기본 키이며, `role_bindings`는 `provider_id + resource_type + resource_id` 범위에 role을 부여한다. 공개 권한 API는 allow/deny를 반환한다. 폐기된 field-view 기능은 활성화하지 않는다.

## 구성

Exposure 전용 판정과 고정 `plant.get` 계약, 권한 행을 반영하지 않던 V2 snapshot 수신 API·exporter는 폐기됐다. 현재 라우트 인벤토리는 [routes-voter.txt](internal/api/testdata/routes-voter.txt)(98개 메서드 항목)에 정의되어 있다. 이 개수는 지원 경로 수이며 실환경 검증 완료를 뜻하지 않는다. [범용 HTTP capability](docs/http-capabilities.md)와 실제 권한을 반영하는 V1 import는 유지한다. 내부 Provider·Application 등록과 신규 조회는 [등록 API 관리](docs/registration-api-management.md)를 따른다.

이번 정리는 의도적인 비호환 변경이다. 이전 스키마 checksum을 가진 DB는 시작 시 거부되고 이전 backup도 현재 스키마와 호환되지 않으므로 새 DB로 시작해야 한다. 기존 데이터를 삭제하거나 자동 변환하지 않는다. 폐기한 snapshot 수신 경로는 404를 반환하고 exporter 실행 파일은 더 이상 제공하지 않는다.

- `pkg/pdp`: 사이드카 없이 Go 서비스에 임베드하는 초경량 인프로세스 Partition 권한 판정 엔진 ([Go SDK 안내](docs/go-sdk.md))
- `pkg/engine`: 저장소·쓰기·역조회까지 포함한 전체 임베디드 Grant 엔진 ([Go SDK 안내](docs/go-sdk.md))
- `internal/grant`: 설정, 모델, JWT/JWKS 검증, 권한 서비스, Rhiza 저장소, Partition PDP와 스키마
- `internal/api`: HTTP route, gRPC PDP 서버, JSON 계약과 인증 경계
- `cmd/grant`: Voter 서버와 명시적 데이터 이전 명령
- `cmd/grant-learner`: 전체 복제 Read-Replica(`replica` 모드) 서버
- `cmd/grant-partition-learner`: 프로바이더 단위 CQRS Partition PDP gRPC 서버
- `cmd/grant-admin`: 독립형 관리 UI 서버

## 개발 검증

```sh
go test ./...
go vet ./...
CGO_ENABLED=0 go build ./cmd/...
sh scripts/verify-runtime-tools.sh
sh scripts/verify-rhiza-deployment.sh
```

로컬 3-voter 검증은 별도 Docker container와 임시 디렉터리를 만든다. 현재 Kubernetes context는 사용하지 않는다.

```sh
KEEP_GRANT_FIXTURE=1 sh scripts/verify-go-three-voter.sh
```

## 실행과 배포

[로컬 개발](docs/local-development.md), [런타임 구성](docs/runtime-modes.md), [데이터 이전과 복구](docs/backup-restore.md)를 먼저 확인한다. 기존 Hiqlite 디렉터리는 Rhiza 파일과 호환되지 않으므로 별도 경로로 명시적으로 이전한다.

독립형 관리 UI의 로그인, 환경 변수, Goauthy 설정은 [관리 UI 안내](docs/admin-ui.md)를 따른다. 전체 통합 명세는 [통합 스펙](docs/SPEC.md)을 참조한다.

Kubernetes 기본 배포는 3 voter를 유지하며, 같은 Rhiza object-store bucket과 prefix를 공유한다. 운영 환경은 `deploy/overlays/production`과 별도로 공급하는 `grant-rhiza-storage` Secret을 사용한다. `deploy/overlays/ephemeral`에는 폐기 가능한 로컬 S3 fixture가 포함된다. Compose는 명시적인 단일 voter 구성이고 새 `grant_rhiza_data` volume을 사용한다. 기존 `grant_data` volume은 삭제하거나 재사용하지 않는다.

[API 계약](docs/porting-go-http-contract.md), [권한 모델](docs/authorization-model.md), [스키마](docs/database-schema.md)를 함께 관리한다. 스키마나 릴레이션 의미가 바뀌면 스키마 문서도 갱신한다. 이전 Rust/Hiqlite 운영 문서는 [history/hiqlite](docs/history/hiqlite)에 보존한다.

The unreleased [provider-bound user authorization API](docs/provider-user-authorization.md) documents application-free private batch checks and candidate filtering.
