# 폐쇄망 반입 절차

## 의존성

| 의존성 | 용도 |
| --- | --- |
| Ansible Core와 해당 Python 런타임 | localhost playbook 실행 |
| Python 3.9 이상과 Jinja2 | 수집·분석·HTML 생성. 배포판의 Ansible 내장 Jinja2도 사용 가능 |
| 대상 OCP에 맞는 `oc` | Kubernetes/OpenShift API 및 로그 |
| Bash, OpenSSL | 요약 실행기와 X.509 해석 |
| OpenSSH 클라이언트 및 known_hosts | 승인된 SSH를 사용할 때만 필요 |
| 신뢰 CA 번들 | API/모니터링/공개 인증서 TLS 검증 |

Ansible Galaxy collection, 인터넷 서비스, 외부 AI, 컨테이너 이미지, 노드 패키지 설치에 의존하지 않습니다.

## 반입

1. 연결망에서 검토한 main 커밋으로 소스만 묶습니다. `git archive`는 Git에 추적되는 파일만 포함합니다. 고객사 보고서, 클러스터 설정, kubeconfig, 비밀키는 별도로 관리합니다.

   ```bash
   git archive --format=tar.gz --prefix=ocp-regular-checkreport/ HEAD > ../ocp-regular-checkreport.tar.gz
   sha256sum ../ocp-regular-checkreport.tar.gz > ../ocp-regular-checkreport.tar.gz.sha256
   ```

2. 대상 Bastion OS와 아키텍처에 맞는 서명 검증된 RPM 및 모든 의존 RPM을 승인된 연결망 저장소에서 준비합니다. Python venv를 사용하면 조직이 고정·검증한 Ansible/Jinja2 및 전이 의존 wheel을 함께 가져와 `pip --no-index --find-links /approved/wheels -r /approved/requirements.lock`으로 설치합니다. 의존 패키지를 이 프로젝트에 번들하지 않습니다.
3. 고객 OCP 버전에 맞는 Red Hat `oc` 배포본을 준비해 공급업체 체크섬으로 확인합니다. 승인된 반입 절차를 거친 뒤 Bastion에서 압축을 풀고, 설치 위치를 `/data/ocp-healthcheck`로 정하거나 직접 해당 소스 디렉터리로 이동하세요.
4. 반입 전후 SHA-256을 비교합니다. Bastion에서 `ansible-playbook --version`, `python3 --version`, `oc version --client`, `openssl version`을 확인합니다. Python 의존성은 Ansible이 실행되는 Python 환경에 설치합니다.
5. Fixture 테스트와 Syntax Check를 먼저 실행합니다. 이후 승인된 kubeconfig, TLS CA, SSH known_hosts를 고객 환경에서 별도로 준비하고 실제 수용 테스트를 진행합니다.
