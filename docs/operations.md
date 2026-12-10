# Bastion 운영 설정

기본 실행은 현재 `oc` 컨텍스트에 연결합니다. 대상 환경의 TLS 검증이 활성화된 고객사 kubeconfig와 신뢰할 CA를 사용하세요. 모니터링 Route에는 HTTPS 호스트명 검증을 적용하며, 리다이렉트 및 프록시를 따라가지 않습니다. 사설 CA는 `monitoring_ca_file`로 지정합니다. Kube API·모니터링·OAuth 인증서 endpoint 조회에도 이 신뢰 설정을 사용합니다.

## 권한

- 클러스터 조회 계정에 필요한 API의 `get/list`만 부여합니다. `nodes`, `pods`, `events`, workload·storage API, `clusterversions`, `clusteroperators`, `machineconfigpools`, 읽는 Operator API와 공용 CSR을 점검 범위에 맞춰 승인합니다.
- Pod 로그는 대상 Namespace의 `pods/log get`이 필요합니다. `nodes/proxy get`은 제약이 큰 권한입니다. 기존 승인된 계정이 없으면 고객사 정책에 따라 로그 영역을 UNKNOWN으로 유지하거나 SSH를 승인받습니다.
- 모니터링 Route 접근은 클러스터 정책에 맞는 `cluster-monitoring-view` 계열 권한과 해당 Route 조회 권한이 필요합니다. 토큰은 메모리에서만 사용합니다.
- 인증서 Secret 소스는 고객이 정확한 리소스명을 승인한 경우만 사용합니다. 가능한 경우 공개 ConfigMap을 우선 사용합니다. 필요한 경우 그 Namespace의 `secrets get`에 단일 `resourceNames`를 지정하세요. Kubernetes의 GET은 객체 단위 권한이므로 필드 단위 RBAC가 아닙니다. 도구는 CLI 출력에서 승인된 공개 필드만 선택합니다.
- 고객사 정책에서 접속을 허용한 노드만 SSH 인벤토리에 등록합니다. 호스트 키를 사전 검증해 known_hosts에 배포하세요. SSH 수집에 사용하는 읽기 계정은 필요할 때만 저널 읽기 권한을 부여합니다. 자동 sudo나 패키지 설치를 하지 않습니다.

## 사용자 설정

```bash
ansible-playbook healthcheck.yaml \
  -e healthcheck_config=/secure/path/customer-policy.json \
  -e healthcheck_ssh_inventory=/secure/path/customer-ssh.json \
  -e healthcheck_cert_inventory=/secure/path/customer-certs.json \
  -e healthcheck_output=/secure/path/reports
```

`vars/policy.json`의 키만 오버라이드할 수 있습니다. 예를 들어 `{"log_hours":48,"pvc_warn_percent":85,"certificate_overrides":{"Service CA":{"warn_days":60,"fail_days":15}}}`를 사용합니다. 기본 동시 수집 1, 요청 간 최소 120ms, 수집 요청 최대 500건, 각 명령 최대 12초, 응답 24MiB(HTTP 4MiB)입니다. 대형 클러스터는 태그를 나누거나 승인 후 한도를 변경하세요.

고객사 SSH 인벤토리는 아래와 같은 로컬 JSON 객체입니다. 키는 Kubernetes 노드명입니다. 예시는 예약 도메인입니다.

```json
{
  "node-example": {
    "host": "node.example.invalid",
    "user": "readonly",
    "known_hosts": "/secure/path/known_hosts",
    "identity_file": "/secure/path/identity"
  }
}
```

공개 인증서 인벤토리는 JSON 배열입니다. `kind`는 `configmap` 또는 `secret`, `field`는 공개 PEM 필드입니다. Secret은 공개 인증서 필드의 내부 허용 목록도 적용합니다.

```json
[
  {"component":"Ingress Router","kind":"secret","namespace":"openshift-ingress","name":"customer-approved-cert","field":"tls.crt"}
]
```

## 현장 수용 테스트

1. 현재 Context와 승인 계정으로 접근을 확인합니다. 사전 결과의 권한 부족과 N/A를 확인합니다.
2. `--tags cluster`로 시작한 뒤 영역을 늘립니다. 운영 장애를 인위적으로 생성하지 않습니다.
3. 같은 클러스터에서 다시 실행하고 보고서의 이전 실행·요청 수·경과 시간·상태 비교를 검토합니다. 클러스터 모니터링에서 API 요청률과 노드 부하도 별도로 관측합니다.
4. 고객 제출본을 열어 인코딩과 레이아웃을 확인합니다. 고객 식별자, 내부 주소, 경로, 업무 데이터가 남았는지 검토하세요.
