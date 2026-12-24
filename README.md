# Dependency Patch Priority & Exploit Risk API

**Track 3 — 해외 마이크로 B2B·개발자용 유료 API (RapidAPI / API.market / Zyla) 3호 실물.**

공식 무인증 보안 소스 3종(OSV.dev 취약점, CISA KEV 실제 악용 카탈로그, FIRST EPSS 30일 악용 확률)을 묶어
패키지@버전 하나에 대해 **패치 우선순위 점수(0~100)**, **익스플로잇 위험 플래그**, **안전 업그레이드 버전**,
**CI/CD 게이트 불리언(`ci_should_fail`)** 을 한 번에 반환한다.

> Informational risk scoring only — not a guarantee of exploitability. Independent tool, not affiliated with OSV.dev, CISA or FIRST.

## 라이브 서비스 · 배포 상태 (2026-12-25)

| 항목 | 값 |
| --- | --- |
| Base URL | https://dependency-patch-priority-api.onrender.com |
| 헬스 체크 | https://dependency-patch-priority-api.onrender.com/health — HTTP 200 `{"status":"ok", ...}` (2026-12-25 실측) |
| 문서 / OpenAPI | https://dependency-patch-priority-api.onrender.com/docs · https://dependency-patch-priority-api.onrender.com/openapi.json (저장소 `docs/openapi.json`이 정본 · 2026-12-25 갱신, 다음 Render 배포 후 라이브 `/openapi.json`에 반영) |
| API.market | https://api.market/store/workflowrefugee/dependency-patch-priority — **In Review** (2026-12-24 재제출 · 승인 전에는 404) |
| MCP 엔드포인트 | https://prod.api.market/api/mcp/workflowrefugee/dependency-patch-priority (API.market 승인 후 활성) |
| 카탈로그(허브) | https://tehygh-hue.github.io/b2b-api-mcp-hub/#dependency-patch-priority |

### 빠른 실행 (라이브)

```bash
curl -X POST "https://dependency-patch-priority-api.onrender.com/v1/package-risk" \
  -H "Content-Type: application/json" \
  -d '{"ecosystem": "Maven", "package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"}'
```

위 Render URL로 직접 호출하면 인증 헤더 없이 동작한다(2026-12-25 실측). API.market 게이트웨이 경유 시에는 API.market 대시보드가 알려준 인증 헤더를 붙인다.

### 요금제 (API.market, 2026-12-24 기준)

| 플랜 | 가격 | 호출 한도 | 초과 처리 | 대상 |
| --- | --- | --- | --- | --- |
| **Free trial** | $0 | 50 calls / 7일 | HARD — 초과 호출 없음 | 평가용, 엔드포인트 5개 전부 |
| **Pro** | $19 / mo | 1,000 calls / mo | HARD | Teams / repos (1 batch call audits 50 packages) |
| **Ultra** | $49 / mo | 5,000 calls / mo | HARD | Security teams / release-gate automation |

RapidAPI 리스팅 초안(`RAPIDAPI_LISTING.md`)의 사다리는 별도다: Free 20/mo · Pro $19/mo 1,000 · Ultra $49/mo 5,000 (아직 미제출).

## 엔드포인트

| Method | Path | operationId (MCP 툴명) | 설명 |
| --- | --- | --- | --- |
| GET | `/health` | `health_check` | 헬스 체크 |
| GET | `/`, `/openapi.json`, `/docs` | `service_index` / — | 서비스 인덱스 / OpenAPI 3.1 스키마 / Swagger UI |
| POST | `/v1/package-risk` | `package_patch_priority` | 패키지@버전 1건 패치 우선순위 점수 + 밴드 + 조치 + KEV/EPSS + 수정 버전 |
| POST | `/v1/batch-audit` | `batch_audit_dependencies` | 의존성 1~50건 일괄 감사 + CI 게이트 요약 |
| POST | `/v1/kev/check` | `kev_epss_exploit_check` | CVE 1~100건 CISA KEV 여부 + 랜섬웨어 연계 + EPSS 조회 |

### `POST /v1/package-risk` 입력

```json
{
  "ecosystem": "Maven",
  "package": "org.apache.logging.log4j:log4j-core",
  "version": "2.14.1",
  "ci_threshold": 75,
  "include_vulnerabilities": true,
  "max_vulnerabilities": 20
}
```

- `ecosystem`: `npm`, `PyPI`, `Go`, `Maven`, `crates.io`, `RubyGems`, `NuGet`, `Packagist`, `Pub`, `Hex`, `SwiftURL`, `ConanCenter`, `GitHub Actions`, `Debian`, `Alpine`, `Ubuntu` (대소문자 무시, `pypi`→`PyPI`·`cargo`→`crates.io` 등 별칭 허용).
- `package` / `version`: 생태계가 기대하는 정확한 이름·버전 (공백 불가).
- `ci_threshold`: `patch_priority_score`가 이 값 이상이면 `ci_should_fail: true` (기본 75 = `critical_patch_now`).

### `POST /v1/package-risk` 응답 핵심 필드

| 필드 | 내용 |
| --- | --- |
| `patch_priority_score` / `priority_band` | 0~100 점수 · `none`(0) / `low`(1~24) / `medium`(25~49) / `high`(50~74) / `critical_patch_now`(75~100) |
| `ci_should_fail` / `ci_threshold` | CI/CD 게이트용 불리언. `score >= ci_threshold` |
| `action_required` | `code`(`PATCH_NOW` → `PATCH_THIS_SPRINT` → `SCHEDULE_PATCH` → `MONITOR` → `NO_ACTION`), `priority`, `summary`, `steps[]` |
| `in_cisa_kev` / `known_ransomware_use` | KEV 등재 여부 / KEV `knownRansomwareCampaignUse == "Known"` 여부 (KEV 소스 실패 시 `null`) |
| `kev_count` / `ransomware_count` | 해당 패키지 취약점 중 KEV·랜섬웨어 연계 개수 |
| `max_cvss` / `max_epss` / `max_epss_percentile` | 취약점 중 최댓값 |
| `fixed_versions` / `recommended_fixed_version` | OSV affected ranges의 모든 `fixed` 버전과 그중 최고 버전(전체 정리 목표 업그레이드) |
| `vulnerability_count` / `advisory_count_raw` | CVE 기준 병합된 고유 취약점 수 / OSV 원본 권고 수(GHSA+PYSEC 중복 포함) |
| `vulnerabilities[]` | 취약점별 `id`, `advisory_ids`, `cve_ids`, `severity`, `cvss_score`(+`cvss_vector`, `cvss_source`), `epss`, `epss_percentile`, `in_cisa_kev`, `known_ransomware_use`, `kev{...}`, `fixed_versions`, `priority_score`, `priority_band`, `priority_components`, `osv_url`, `nvd_url`, `references` |
| `risk_breakdown` | 공식, 상위 취약점 구성요소, 누적 합, `final_score`, `score_capped`, `scoring_model` 상수 |
| `evidence` | `sources_checked`, `sources_failed`(부분 실패 시 `partial: true`), `osv_requests`, `epss_requests`, `kev_catalog{version,released,count}`, `epss_date`, `unique_cves` |

## 패치 우선순위 스코어링 로직 (v1.0, 결정적·감사 가능)

```
vuln_priority = min(100, cvss_score*4.0 + epss*30.0 + 25.0*in_cisa_kev + 15.0*known_ransomware_use)

cvss_score          CVSS v3.0/v3.1 공식 base score (OSV 벡터에서 계산) → 0~40점
                    CVSS v4 전용 권고는 database_specific.severity 라벨 매핑(CRITICAL 9.5 · HIGH 8.0 · MODERATE 5.5 · LOW 3.0)
epss                FIRST EPSS 30일 악용 확률(0~1) → 0~30점 (CVE 여러 개면 최댓값)
in_cisa_kev         CISA KEV 등재 → +25
known_ransomware    KEV knownRansomwareCampaignUse == "Known" → +15

patch_priority_score = min(100, round(top_vuln_priority + 0.20 × sum(other_vuln_priorities)))

bands: none 0 · low 1–24 · medium 25–49 · high 50–74 · critical_patch_now 75–100
ci_should_fail = patch_priority_score >= ci_threshold (기본 75)
```

- **CVE 기준 병합**: OSV는 PyPI 등에서 같은 CVE를 가리키는 GHSA·PYSEC 권고를 함께 반환한다. 같은 CVE(또는 CVE가 없으면 id)끼리 한 레코드로 병합해 이중 가산을 막는다. `advisory_count_raw`로 원본 수를 함께 공개한다.
- **CVSS 계산**: OSV `severity[]`의 CVSS v3 벡터로 공식 FIRST base score를 직접 계산한다. v4 벡터만 있는 권고는 점수를 계산하지 않고 severity 라벨로 대체하며 `cvss_source`에 근거를 표시한다.
- **수정 버전**: 요청 패키지명·생태계와 일치하는 `affected[].ranges[]`의 `fixed` 이벤트만 수집(GIT 해시 제외). `recommended_fixed_version`은 매칭된 모든 권고 수정 버전 중 최고 버전.
- **부분 실패**: OSV.dev는 필수(실패 시 503). CISA KEV·FIRST EPSS는 실패해도 나머지로 200 응답하고 `evidence.sources_failed` / `partial: true`로 알린다(KEV 실패 시 `in_cisa_kev`·`known_ransomware_use`는 `null`).

## `POST /v1/batch-audit`

- 입력: `items[]` 1~50건(`label`, `ecosystem`, `package`, `version`), `ci_threshold`(기본 75), `include_vulnerabilities`(기본 false), `max_vulnerabilities`(기본 3).
- 응답: `summary`(등급별 개수, `ci_should_fail`, `packages_to_patch`, `highest_score`, `worst_package`, `kev_packages`, `ransomware_packages`, `total_vulnerabilities`) + `results[]`(점수 내림차순) + `evidence`.
- 같은 package@version은 한 번만 OSV 조회(캐시 공유), EPSS는 배치 전체 CVE를 한 번에(100개 단위 청크) 조회.

## `POST /v1/kev/check`

- 입력: `cve_ids[]` 1~100건(쉼표 문자열 허용), `include_epss`(기본 true).
- 응답: `results[]`(KEV 먼저, 그다음 EPSS 내림차순) — `cve_id`, `in_cisa_kev`, `known_ransomware_use`, `kev{vendor_project, product, vulnerability_name, date_added, due_date, required_action, short_description, ransomware_use, cwes}`, `epss`, `epss_percentile`, `epss_date`, `nvd_url` + `summary`(개수, `highest_epss`, `kev_share`).
- KEV·EPSS 둘 다 실패하면 503, 하나만 실패하면 200 + `partial: true`.

## 로컬 실행

```bash
cd monetization_2500/rapidapi-03-patch-priority
pip install -r requirements-dev.txt
python3 -m pytest -q                 # 49건 (모의 44 + 라이브 5)
python3 -m pytest -q -m "not live"   # 오프라인 (OSV/KEV/EPSS 목킹)
uvicorn app.main:app --reload --port 8000
# http://127.0.0.1:8000/docs
curl -s -X POST http://127.0.0.1:8000/v1/package-risk \
  -H 'Content-Type: application/json' \
  -d '{"ecosystem": "Maven", "package": "org.apache.logging.log4j:log4j-core", "version": "2.14.1"}'
python3 scripts/build_docs.py        # docs/openapi.json + docs/SAMPLE_OUTPUT.md 재생성
```

## 배포 (무료)

### Render

저장소 루트에 `render.yaml` 포함 (service name `dependency-patch-priority-api`).
Render → New → Blueprint → 이 저장소 선택 (또는 서비스 폴더를 root로 지정):

- Build: `pip install -r requirements.txt`
- Start: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
- Health: `/health`
- 무료 플랜: 15분 유휴 후 슬립, 첫 요청 ~30–60초 콜드스타트.

### Docker

```bash
docker build -t dependency-patch-priority-api .
docker run -p 8000:8000 -e PORT=8000 dependency-patch-priority-api
```

### 환경변수

| 변수 | 설명 |
| --- | --- |
| `RAPIDAPI_PROXY_SECRET` | (선택) 설정하면 POST 엔드포인트에 `X-RapidAPI-Proxy-Secret` 헤더 필수. RapidAPI Secret Headers와 동일 값. 미설정 시 검사 비활성. `/health`·`/`는 항상 공개. |
| `CACHE_TTL_SECONDS` | (선택) OSV 응답 인프로세스 캐시 TTL(초), 기본 300. 0이면 비활성. |
| `KEV_CACHE_TTL_SECONDS` | (선택) CISA KEV 카탈로그 캐시 TTL(초), 기본 21600(6시간). |
| `EPSS_CACHE_TTL_SECONDS` | (선택) EPSS CVE별 캐시 TTL(초), 기본 3600(1시간). |

## 마켓플레이스 등록

- **RapidAPI** (제출 전 초안): `RAPIDAPI_LISTING.md` + `docs/openapi.json` 업로드 (Free 20/mo · Pro $19/mo 1,000 · Ultra $49/mo 5,000)
- **API.market** (**In Review**, 2026-12-24 재제출): `API_MARKET_LISTING.md` + `docs/openapi.json` (operationId 고정 → MCP 툴 자동 생성, 20% 수수료·당일 정산)
- **Zyla**: 같은 `docs/openapi.json` 사용

## 소스·한계 (정직 고지)

- 공식 무인증 소스 3종: OSV.dev(`api.osv.dev/v1/query`), CISA KEV 피드(`cisa.gov`), FIRST EPSS(`api.first.org/data/v1/epss`).
- OSV.dev는 정확한 패키지명·생태계·버전 단위 조회. 이름이 생태계 형식과 다르면 결과가 0건일 수 있다(예: Maven은 `org.apache.logging.log4j:log4j-core`).
- CVSS v4 전용 권고는 v4 공식 점수를 계산하지 않고 severity 라벨 대체값을 쓴다(`cvss_source`에 명시).
- EPSS·KEV는 날짜에 따라 변한다. 응답의 `evidence.kev_catalog.version`·`epss_date`로 기준일을 확인할 것.
- `recommended_fixed_version`은 매칭된 모든 권고의 수정 버전 중 최고 버전이다. 생태계 브랜치 정책에 따라 실제 최소 안전 버전은 다를 수 있으니 릴리스 노트로 확인할 것.
- 상태 저장 없음(무상태). 업스트림 응답 인프로세스 TTL 캐시만 사용.

## 구조

```
app/main.py        FastAPI 앱, 요청 모델, 엔드포인트, 선택적 프록시 시크릿 가드
app/schemas.py     Pydantic v2 요청 모델 (예시·검증 포함)
app/sources.py     OSV.dev / CISA KEV / FIRST EPSS fetch + TTL 캐시
app/cvss.py        CVSS v3.0/v3.1 base score 계산 + severity 라벨 매핑
app/scoring.py     병합·스코어링·조치 권고·패키지/배치/KEV 오케스트레이션
tests/test_api.py  pytest 49건 (모의 44 + 라이브 5)
tests/fixtures/    라이브 API에서 캡처한 원본 응답 샘플 (KEV는 6건 발췌)
docs/openapi.json  정적 OpenAPI 3.1 스키마 (3곳 마켓 공용)
docs/SAMPLE_OUTPUT.md  실제 라이브 요청/응답 JSON + pytest 결과
scripts/build_docs.py  docs 재생성 스크립트
render.yaml / Dockerfile / requirements.txt / pytest.ini
```
