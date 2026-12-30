# Grant Go SDK (`pkg/pdp` & `pkg/engine`)

Grant의 권한 엔진은 독립 서버나 사이드카 없이 Go 서비스에 직접 임베드할 수 있도록 두 개의 공개 패키지로 제공됩니다.

| 패키지 | 용도 | 실행 요구사항 |
| --- | --- | --- |
| [`github.com/mrchypark/grant/pkg/pdp`](../pkg/pdp/pdp.go) | **인프로세스 단일 프로바이더 PDP** (읽기 전용 권한 판정, `UserBatchCheck`, HTTP/gRPC capability 판정, 로컬 JWT/JWKS 검증) | Voter의 `/partition` 엔드포인트 + 파티션 토큰만 필요 (컨센서스·WAL·오브젝트 스토리지 없음; Go 링커가 미사용 패키지를 제거하여 최소 바이너리 ~9.4MB) |
| [`github.com/mrchypark/grant/pkg/engine`](../pkg/engine/engine.go) | **임베드 전체 Grant 엔진** (역할·바인딩 쓰기, 역방향 리소스 조회 `LookupResources`, 다중 프로바이더 `/partition` 피드 제공, Rhiza 스토리지) | Rhiza 임베드/클러스터/매니지드 런타임 |

## 1. `pkg/pdp`: 사이드카 없는 인프로세스 권한 판정

일반·guarded learner 모두 단일 provider의 [로컬 투영](partition-pagination.md#local-decisions-and-freshness)에서 권한을 판정합니다. 판정 중 voter를 호출하거나 동기화를 기다리지 않습니다. `Sync`와 `RunRefresh`는 판정과 분리합니다. JWT 서명 키를 가져오는 JWKS 통신은 별개입니다.

- 비루프백 `http://` 엔드포인트는 기본 차단되며, 클러스터 내부 평문 통신이 필요할 때만 `AllowInsecureHTTP: true`를 명시합니다.
- `Token`은 최소 32바이트여야 하며, `ProviderID`로 `"grant-management"`는 허용되지 않습니다.
- `Config.MaxStaleness`와 `GuardedConfig.MaxStaleness`의 기본값은 45초입니다. `PDPConfig.MaxStaleness`의 기본값은 30초이며 PDP에는 더 짧은 제한이 적용됩니다. 초기 동기화 전이나 유효 시간이 지나면 판정은 `503`으로 실패합니다. 이 시간은 마지막 동기화 이후의 경과 시간이지 철회 전파 기한이 아닙니다.
- 종료 시 `learner.Close()` 전에 반드시 `RunRefresh` 컨텍스트를 취소하고 고루틴 종료를 대기합니다.

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"github.com/mrchypark/grant/pkg/pdp"
)

func main() {
	ctx, cancel := context.WithCancel(context.Background())

	learner, err := pdp.Open(pdp.Config{
		Endpoint:          "http://operable-grant.operable.svc.cluster.local:8080/partition",
		Token:             os.Getenv("GRANT_PARTITION_TOKEN"),
		ProviderID:        "docs",
		RefreshInterval:   2 * time.Second,
		MaxStaleness:      45 * time.Second,
		LongPollWait:      15 * time.Second,
		DataDir:           "/var/cache/grant-pdp", // 비워두면 :memory: 사용
		AllowInsecureHTTP: true,                   // 클러스터 내부 HTTP 허용 시 명시
	})
	if err != nil {
		log.Fatal(err)
	}

	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
		_ = learner.Close()
	}()

	if err := learner.Sync(ctx); err != nil {
		log.Printf("initial sync failed (will retry): %v", err)
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = learner.RunRefresh(ctx, 0) // Config.RefreshInterval 사용
	}()

	verifier, err := pdp.NewJWKSVerifier(pdp.JWTConfig{
		JWKSURL:  "https://auth.example.com/.well-known/jwks.json",
		Issuer:   "https://auth.example.com",
		Audience: "my-service",
	}, nil)
	if err != nil {
		log.Fatal(err)
	}

	decisionEngine, err := pdp.New(learner, verifier, pdp.PDPConfig{
		PEPClientID:  "docs-pep",
		MaxStaleness: 45 * time.Second,
	})
	if err != nil {
		log.Fatal(err)
	}

	// 1) 직접 권한 판정 (MaxStaleness fail-closed 적용)
	allowed, slot, err := decisionEngine.CheckPermission(ctx, pdp.CheckRequest{
		OrganizationID: "org-1",
		SubjectType:    "user",
		SubjectID:      "u1",
		ActionID:       "docs.file.read",
		ResourceType:   "file",
		ResourceID:     "f1",
	})
	if err != nil {
		log.Printf("permission check error (status=%d): %v", pdp.ErrorStatus(err), err)
		return
	}
	fmt.Printf("allowed=%v slot=%d\n", allowed, slot)

	// 2) JWT 검증 포함 배치 권한 판정
	res, err := decisionEngine.UserBatchCheck(ctx, "Bearer <jwt>", "org-1", "docs", []pdp.ApplicationCheck{
		{Action: "docs.file.read", Resource: pdp.AuthorizationResource{ProviderID: "docs", ResourceType: "file", ID: "f1"}},
	})
	if err != nil {
		log.Printf("batch check error (status=%d): %v", pdp.ErrorStatus(err), err)
		return
	}
	fmt.Printf("policyRevision=%d results=%+v\n", res.PEPPolicyRevision, res.Results)
}
```

### 직접 호출과 일관성

- `learner.Query`, `CheckProjectionPermission`, `GetActiveHTTPCapabilityCatalog`, `GetActiveGRPCCapabilityCatalog` 및 `PDP.CheckPermission`은 일관성 값으로 빈 문자열 또는 `local`만 받습니다. `linearizable`은 `400` 오류이며 동기화를 유발하지 않습니다.
- 직접 읽기도 learner의 최신성 제한을 받습니다. `Query`는 원시 SQL 조회이지 사용자 인가 API가 아닙니다. `IsFresh`는 특정 철회가 적용됐는지 알려주지 않습니다.
- [배치 SQL](partition-pagination.md#user-batch-sql)을 포함한 한 판정은 같은 로컬 출처·슬롯·revision에 고정됩니다. 뷰가 교체되면 부분 결과를 버리고 설치된 뷰에서만 재시도합니다. 별도의 두 호출이 같은 스냅샷을 공유하지는 않습니다.


### Kubernetes Guarded Learner (`pdp.OpenGuarded`)

guarded 전송은 백그라운드 동기화에 사용합니다. 판정마다 `Sync`를 호출하지 않습니다. 아래 코드는 생성 예시입니다. 실제 사용 시에는 일반 learner와 마찬가지로 초기 동기화와 `RunRefresh`가 필요합니다.

Rhiza Operator가 주입하는 바인딩 환경 변수(`RHIZA_PARTITION_*`)를 사용해 Service/RhizaCluster 아이덴티티를 검증하려면 `pdp.OpenGuarded`를 사용합니다.

```go
package main

import (
	"log"
	"os"
	"time"

	"github.com/mrchypark/grant/pkg/pdp"
	partition "github.com/mrchypark/rhiza/pkg/partitionclient"
)

func openGuarded() (*pdp.Learner, error) {
	binding, err := partition.BindingFromEnv(os.Getenv)
	if err != nil {
		return nil, err
	}
	k8s, ns, err := partition.NewInClusterServiceClient("")
	if err != nil {
		return nil, err
	}
	return pdp.OpenGuarded(pdp.GuardedConfig{
		Binding: binding,
		Guard: pdp.GuardConfig{
			Kubernetes:            k8s,
			Namespace:             ns,
			Endpoint:              os.Getenv("GRANT_PARTITION_ENDPOINT"),
			Token:                 os.Getenv("GRANT_PARTITION_TOKEN"),
			AllowAsyncLossConsent: binding.AllowAsyncLossConsent,
		},
		DataDir:           "/var/cache/grant-pdp",
		RefreshInterval:   2 * time.Second,
		AllowInsecureHTTP: true,
	})
}

func main() {
	learner, err := openGuarded()
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = learner.Close() }()
}
```

## 2. `pkg/engine`: 전체 임베드 Grant 엔진

RBAC 관리 쓰기, `LookupResources` 역방향 조회, 또는 하위 `pkg/pdp` 클라이언트들에 `/partition` 피드를 직접 제공해야 하는 경우 `pkg/engine`을 사용합니다. [계약 변경과 투영의 원자적 갱신](database-schema.md#provider-단위-cqrs-권한-투영-테이블-rhiza-pkgpartition)을 모든 쓰기에 일반화하지 마세요. 커밋 후 투영을 갱신하는 경로도 있습니다.

```go
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"

	"github.com/mrchypark/grant/pkg/engine"
)

func main() {
	ctx := context.Background()
	eng, err := engine.Open(ctx, engine.Config{
		Security: engine.SecurityConfig{BootstrapUserID: "owner"},
		Database: engine.DatabaseConfig{
			DataDir:                "/var/lib/grant",
			DefaultReadConsistency: engine.ReadStrong,
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = eng.Close() }()

	if err := eng.Bootstrap(ctx); err != nil {
		log.Fatal(err)
	}

	// 권한 판정
	decision, err := eng.CheckAuthorization(ctx,
		engine.AuthorizationSubject{SubjectType: "user", ID: "owner", OrganizationID: "owner"},
		"organization.group.manage",
		engine.AuthorizationResource{ProviderID: "grant", ResourceType: "organization", ID: "owner"},
		engine.ReadStrong,
	)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("allowed=%v reason=%s\n", decision.Allowed, decision.Reason)

	// (선택) 디스크 캐시는 NewPartitionTokenRegistry 호출 전에 설정
	if err := eng.ConfigurePartitionFeedCache("/var/cache/grant-feed", 128<<20); err != nil {
		log.Fatal(err)
	}

	// (선택) 하위 pkg/pdp 소비자에게 /partition 피드 제공
	reg, err := eng.NewPartitionTokenRegistry(map[string]string{
		"docs": "provider-docs-secret-token-at-least-32-bytes",
	})
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/partition", reg.Handler())
	_ = mux
}
```

## 3. 고속 리스트 권한 스코프 & 응답 확장 검증 (`pkg/pdp`)

`pkg/pdp`는 로컬 SQLite 인덱스와 출처·`AppliedSlot`·provider revision을 키에 포함한 스코프 캐시를 사용합니다. 반환받은 `ScopeSnapshot`은 해당 판정 시점의 결과입니다. 새 요청에서 이전 허용을 재사용하지 마세요.

- `pdp.ResolveRecordScope(ctx, bearer, orgID, providerID, capabilityID, capabilityVersion)` → `*pdp.ScopeSnapshot` (불변 스냅샷: `Slot()`, `ContainerAllowed()`, `Len()`, `Contains(id)` O(1) 0-copy 조회, `SortedIDs()` 방어적 복사본)
- `pdp.VerifyResponseReferences(ctx, bearer, orgID, input)` → `([]bool, bool, error)` (참조별 허용 마스크와 전체 허용 여부를 동일 `AppliedSlot`에서 반환)
- 사이드카(`grant-partition-learner`) 모드에서도 `DecideHttpCapability`가 `RecordScope`(`containerAllowed` / `ids` / `overflow`)와 `ResponseAuthorization`을 로컬 프로젝션으로 직접 처리합니다.
- `pdp.AuthorizationResource`는 JSON 언마샬링 시 Go 정식 키(`providerId`, `resourceType`, `id`)와 HTTP/gRPC 와이어 키(`provider`, `type`, `id`)를 모두 수용합니다(서로 충돌하는 별칭이 동시에 오면 에러 반환).

상세 아키텍처는 [docs/designs/high-speed-list-record-scope.md](./designs/high-speed-list-record-scope.md)를 참고하세요.

## 4. 에러 코드 매핑

두 패키지 모두 `ErrorStatus(err)`를 제공하므로 HTTP/gRPC 핸들러에서 상태 코드(`400`, `401`, `403`, `404`, `412`, `503` 등)를 바로 추출할 수 있습니다.
