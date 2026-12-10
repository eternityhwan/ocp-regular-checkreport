# OpenShift Universal Health Check Toolkit

Bastion에서 OpenShift 상태를 순차 조회하고 한국어 정기점검 보고서를 생성합니다. 이번 변경은 OCP 4.22.9 형태의 합성 데이터로 검증했습니다. 변경 적용 후 실제 클러스터 재검증은 별도로 수행해야 합니다.

## 빠른 실행

Bastion에 Ansible Core, Python 3, Jinja2, 클러스터 버전에 맞는 `oc`, OpenSSL, Bash를 준비합니다. 승인된 SSH 수집을 쓸 경우 OpenSSH 클라이언트도 필요합니다. 고객사에서 사용할 계정과 현재 `oc` 컨텍스트를 먼저 확인하세요.

```bash
cd /data/ocp-healthcheck
ansible-playbook healthcheck.yaml
ansible-playbook healthcheck.yaml --tags node_logs,certificates
scripts/show-report /path/from/ansible/output
```

출력 경로는 Ansible 마지막 작업의 `Reports:` 항목에 표시됩니다. 결과 열람 명령은 터미널에서만 컬러를 사용하며 `NO_COLOR`로 해제할 수 있습니다. 점검 결과의 FAIL·WARN은 보고서에 기록됩니다. 입력 설정과 보고서 저장 실패는 실행 오류로 구분합니다.

태그는 `cluster`, `node_os`, `node_logs`, `control_plane`, `certificates`, `workload`, `storage`, `network_operators`입니다. 사전 점검과 보고서 출력은 태그 실행에도 포함합니다. 전체 실행에서는 앞선 OS 점검에서 확인한 서비스 상태를 로그 분석에 사용합니다.

## 제공 기능

| 영역 | 주요 항목 |
| --- | --- |
| 사전 점검 | 버전·컨텍스트·인증·권한, API 및 노드 역할 탐색, SNO·Compact·일반 분류, RHEL/RHCOS 구분, Prometheus/Thanos 접근 |
| Cluster | ClusterVersion·Operator Condition, MCP와 Node MachineConfig, Ready와 Scheduling, 업그레이드 이력, Alertmanager, Warning Events |
| 노드 | PromQL 우선 CPU·Memory·Swap·Load·Uptime·파일시스템·inode·NIC·MTU·NTP·OOM, SSH 보완 및 kubelet/CRI-O 상태 |
| 로그 | kubelet, CRI-O와 승인된 SSH 커널 로그. 최근 반복·간헐·과거 이력 분리, 유형별 반복 횟수·최초/최종·대표 메시지·확인 방법 |
| Control Plane | ETCD 지표·Pod, API /readyz·로그, OCP API·Scheduler·Controller·OAuth Pod, static revision |
| 인증서 | 공개 CA ConfigMap, 승인된 개별 필드 및 노드 PEM, 검증된 API/OAuth/모니터링 TLS 리프, CSR, 다중 PEM과 이전 Serial 비교 |
| Workload·Storage | 오류 Pod 및 재시작 차분, 컨트롤러 가용성, Pod 사용량 상위 5개, PV/PVC/CSI, 관측 기반 PVC 용량 추세 |
| Network·Operator | Network/OVN, DNS, Ingress, Registry, 이미지 미러 정책, OLM, NMState, MetalLB, GitOps, Logging, 모니터링 |

[수집 명령과 판정 기준](docs/checks.md) · [권한과 운영 설정](docs/operations.md) · [폐쇄망 반입](docs/offline.md) · [변경 이력](CHANGELOG.md)

## 보고서

`reports/<live|fixture>/<클러스터-ID-해시>/<실행 시각>/`에 생성합니다.

- 플레이북은 영역과 노드별 진행 상태를 표시한 뒤 9개 섹션의 요약을 출력합니다. `summary.txt`에서도 같은 요약을 확인할 수 있습니다. `scripts/show-report`는 TTY에서 컬러를 사용하며 `NO_COLOR`로 끌 수 있습니다.
- 표시 시간대는 기본 `Asia/Seoul`이며 정책 JSON의 `timezone`에 IANA 시간대 이름을 설정해 바꿀 수 있습니다.
- `customer.html`은 종합 상태, 노드 자원, 컴포넌트, 주요 장애와 조치 권고를 보여줍니다. `technical.html`에서는 인증서, 명령, 근거, UNKNOWN 원인, 마스킹한 로그와 과거 이벤트를 펼쳐볼 수 있습니다. 두 HTML은 오프라인에서 열립니다.
- `report.csv`와 `report.json`은 비교 및 후처리용입니다. `raw/observations.masked.json`은 마스킹한 로그와 허용된 점검 관측값입니다. API·Secret 응답 전체는 저장하지 않습니다.
- 요청 수·경과 시간·수집 전후의 ClusterVersion, Node, ClusterOperator 상태 지문 비교를 기록합니다. 비교는 관측된 변화만 표시합니다.

결과는 실행 사용자만 읽을 수 있게 생성합니다. 로그 마스킹 뒤에도 내부 식별자가 포함될 수 있으므로, 고객 외부로 전달하거나 저장소에 올리기 전에 검토하세요.

## 가상 데이터 검증

```bash
python3 -m compileall -q scripts tests
python3 -m unittest discover -s tests -v
ansible-playbook healthcheck.yaml --syntax-check

fixture_dir=$(mktemp -d)
python3 tests/make_fixture.py "$fixture_dir/normal.json"
python3 tests/make_fixture.py "$fixture_dir/fault.json" --fault
ansible-playbook healthcheck.yaml -e "healthcheck_fixture=$fixture_dir/normal.json"
ansible-playbook healthcheck.yaml -e "healthcheck_fixture=$fixture_dir/fault.json"
ansible-playbook healthcheck.yaml --tags node_logs -e "healthcheck_fixture=$fixture_dir/fault.json"
```

Fixture는 외부 호출을 수행하지 않습니다. 정상·오류 fixture를 같은 디렉터리로 반복 실행하면 이전 상태와 재시작 증가량을 비교할 수 있습니다. 합성 데이터의 결과는 현장 OCP 호환성·부하 검증을 대체하지 않습니다.

## 구조

`healthcheck.yaml`과 `roles/`가 실행 영역을 선택합니다. `scripts/`는 수집·판정·출력 모듈입니다. `vars/`는 기본 설정, `rules/`는 로그와 인증서 기준, `templates/`는 HTML 양식, `inventory/`는 localhost 인벤토리입니다. `tests/`에 테스트와 합성 데이터 생성기가 있습니다. `callback_plugins/`에는 별도 요약 출력 방법을 기록합니다. `reports/`는 Git에서 제외합니다.
