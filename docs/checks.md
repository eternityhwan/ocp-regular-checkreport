# 영역별 수집 및 판정 기준

| 영역 | 실행하는 읽기 명령 또는 데이터 소스 | 주요 판정 |
| --- | --- | --- |
| 사전 | `oc version`, `oc config current-context`, `oc whoami`, `oc auth can-i`, `oc api-resources -o name`, `oc get nodes` | 발견 및 연결 성공 확인. 접근 실패와 발견된 API가 없는 경우를 구분 |
| Cluster | `oc get clusterversion version`, `oc get clusteroperators`, `oc get machineconfigpools`, Nodes, Events | Ready=False, Available=False 또는 Degraded=True는 FAIL. 정상 업데이트 중인 MCP는 WARN. 설정 차이는 MachineConfig 상태와 함께 확인 |
| Alertmanager | 발견된 TLS Route의 `GET /api/v2/alerts` | 활성·비사일런스·비억제 알림을 WARN으로 표시. 실제 서비스 장애는 별도 근거 필요 |
| OS | Node Exporter PromQL, 노드 API, 승인된 SSH에서 `/proc/stat`, `/proc/meminfo`, `df`, `ip`, `chronyc`, `timedatectl`, `systemctl is-active` | CPU·Memory·루트 디스크·inode 기본 85%부터 WARN. NTP 비동기화·OOM 증가 WARN. systemd의 명시적 failed/inactive는 FAIL |
| 노드 로그 | 도구에서 지원하는 옵션으로 `oc adm node-logs NODE --unit=kubelet --tail=N --since=-24h --output=json`, SSH에서 `journalctl` | 기본 24시간, 최근 30분에 동일 유형 3건부터 반복. 현재 서비스 이상과 최근 반복이 함께 관측되면 FAIL. 오래된 이벤트는 상세 이력에 남기며, 문자열 error/failed 단독으로 분류하지 않음 |
| Control Plane | `oc get --raw=/readyz?verbose`, 플랫폼 Pod 및 `oc logs`, Static Pod Operator API, ETCD PromQL | API readyz 성공과 각 Pod Ready를 분리. Leader 없음 FAIL, revision 혼재·leader change·DB/commit 임계치 WARN |
| 인증서 | 정확한 ConfigMap/승인된 Secret 공개 필드에 대한 `oc get ... -o jsonpath=...`, CSR API, TLS 공개 리프, 승인된 노드 경로, `openssl x509` | 기본 잔여 30일 이하 WARN, 7일 이하·미유효 FAIL. 인증서 자체 만료와 갱신 이상은 별개. 확인된 Serial 변경만 갱신 관측으로 표시 |
| Workload | Pods, Deployments, StatefulSets, DaemonSets, PromQL topk | 완료·삭제 중 제외. 실패나 CrashLoopBackOff FAIL. Pending·이미지 오류·가용성 저하·재시작 증가 WARN. 재시작 비교는 동일 Pod UID·컨테이너 기준 |
| Storage | PV, PVC, StorageClass, VolumeAttachment, CSI Drivers, Events, `kubelet_volume_stats_*` | PVC Lost와 attachError FAIL. 기본 사용량 80%부터 WARN. 사용 시계열 없으면 UNKNOWN |
| Network/Operator | Network/DNS/Ingress/Registry Operator API, Pod, IDMS/ITMS/ICSP, OLM, NMState/MetalLB/GitOps/Logging/Monitoring API | 장애 Condition과 실패 Phase 우선. 설치되지 않은 선택 API는 N/A. 제공되는 상태 필드에 따라 UNKNOWN 가능 |

PromQL 전체 표현은 `scripts/nodes.py`, `scripts/cluster.py`, `scripts/workloads.py`에 있습니다. Node Exporter의 node label 또는 API 등록 주소를 기준으로 매핑하며, 모호한 경우 UNKNOWN으로 남깁니다. PVC 예측은 같은 클레임 UID와 용량으로 최소 3개 관측치와 기본 3일 기간이 있고, 증가 패턴이 일관될 때만 계산합니다. 예측은 선형 외삽입니다.

로그 건수는 수집된 기간·줄 수 범위 내 건수입니다. CLI 옵션이나 타임스탬프 표현을 지원하지 않고 SSH가 승인되지 않은 경우 UNKNOWN입니다. kubelet scrape 상태는 systemd 상태와 별도입니다. 로그 양성 신호와 실제 사용자 영향은 별도로 확인해야 합니다.

## 알려진 범위

- 직접 `etcdctl member list` 또는 `alarm list`를 실행하는 기능은 없습니다. 멤버별 시계열과 ETCD Pod를 출력합니다.
- ETCD Peer/Serving/Client/Metric 리프, Scheduler/Controller Manager, Machine Config Server 및 개별 로깅 인증서는 공개 필드가 기본 매핑에 없으면 승인된 소스를 지정해야 합니다. TLS 접속은 공개 리프만 보여줍니다. ConfigMap/PEM 소스는 다중 PEM을 지원합니다. 커스텀 Ingress와 모든 Static Pod의 인증서를 자동으로 열거하지 않습니다.
- CSR 발급 이력은 현재 사용 여부와 무관하므로 만료 여부를 상세 정보에만 기록합니다. 현재 소스의 만료·유효 시작 전 인증서는 FAIL입니다. CA 번들에서는 교체 중 공존할 수 있는 개별 CA와 번들 전체를 따로 판정합니다.
- 알려진 자동 갱신 인증서에서 기대 갱신 구간을 지난 이후 동일 Serial이 반복 관측되면 갱신 지연 의심으로 표시합니다. 만료 임박은 별도로 표시합니다. 공식 정책이 확인되지 않은 현재 소스는 UNKNOWN입니다.
- OVN 노드 클라이언트 CSR은 signer와 인증서 Subject로 식별합니다. OCP 4.22 브랜치에 단기 자동 갱신 구현이 있지만 실제 배포에 적용된 설정과 로드된 인증서를 확인하려면 추가 증거가 필요합니다. [OCP 4.22 OVN 소스](https://github.com/openshift/ovn-kubernetes/blob/release-4.22/go-controller/pkg/config/config.go)
- NFS FailedMount는 NFS 오류 메시지에 서버와 Export가 함께 나타날 때 해당 조합으로 묶습니다. 최근 이벤트와 준비되지 않은 현재 Pod가 함께 관측되면 지속 의심으로 표시합니다. 대상이 교체·삭제되었거나 현재 Ready인 경우 과거 이벤트로 표시합니다.
- 순차 요청 수와 경과 시간 계측은 지원합니다. 실제 API 서버의 CPU, 메모리 및 요청 부하는 현장에서 별도로 검증해야 합니다.

참고 자료: [OpenShift 인증서 유형과 정책](https://docs.redhat.com/en/documentation/openshift_container_platform/4.22/html/security_and_compliance/certificate-types-and-descriptions), [모니터링 읽기 API](https://docs.redhat.com/en/documentation/monitoring_stack_for_red_hat_openshift/4.18/html/accessing_metrics/accessing-metrics-as-an-administrator), [oc node-logs 구현](https://github.com/openshift/oc/blob/main/pkg/cli/admin/node/logs.go).
