"""Read public certificate fields only. Never list Secrets or read a private key."""
import base64
import json
import re
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from core import DNS, QueryError, named, timestamp

ROOT = Path(__file__).resolve().parents[1]
POLICIES = json.loads((ROOT/'rules/certificates.json').read_text())
PEM_CERT = re.compile(r'-----BEGIN CERTIFICATE-----[\r\nA-Za-z0-9+/=]+-----END CERTIFICATE-----')
SAFE_FIELD = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.-]*$')


def fields(a, pem):
    # Fixture mode still uses the real local decoder with public certificate text.
    import subprocess
    try:
        proc = subprocess.run(['openssl', 'x509', '-noout', '-subject', '-issuer', '-serial',
                               '-startdate', '-enddate', '-nameopt', 'RFC2253'], input=pem, text=True,
                              capture_output=True, timeout=a.policy['timeout_seconds'],
                              env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'})
    except (OSError, subprocess.TimeoutExpired):
        raise QueryError('OpenSSL 실행 불가') from None
    if proc.returncode:
        raise QueryError('X.509 인증서 파싱 실패')
    parsed = dict(line.split('=', 1) for line in proc.stdout.splitlines() if '=' in line)
    for key in ('notBefore', 'notAfter'):
        try:
            parsed[key] = datetime.strptime(parsed[key].removesuffix(' GMT'), '%b %d %H:%M:%S %Y').replace(tzinfo=timezone.utc)
        except (KeyError, ValueError):
            raise QueryError('유효기간 파싱 실패') from None
    return parsed


def emit(a, component, target, value, policy):
    area = 'certificates'
    entries = PEM_CERT.findall(value or '')
    if not entries:
        a.add(area, component, 'UNKNOWN', '공개 PEM 인증서 필드 없음', target)
    for index, pem in enumerate(entries, 1):
        cert = a.read(area, target, lambda: fields(a, pem), store=False)
        if not cert:
            continue
        begin, end = cert['notBefore'], cert['notAfter']
        days = (end-a.moment).total_seconds()/86400
        overrides = a.policy['certificate_overrides'].get(component, {})
        warn = overrides.get('warn_days', a.policy['certificate_warn_days'])
        fail = overrides.get('fail_days', a.policy['certificate_fail_days'])
        severity = 'FAIL' if days <= fail or begin > a.moment else 'WARN' if days <= warn else 'PASS'
        match = None
        previous = None
        for history in reversed(a.history):
            for row in history.get('checks', []):
                if row['area'] == area and row['check'] == component and row['target'] == f'{target} #{index}':
                    evidence = row['evidence']
                    if isinstance(evidence, dict) and evidence.get('subject') == cert.get('subject'):
                        previous = evidence.get('serial')
                        match = history.get('started_at')
                        break
            if match:
                break
        serial = cert.get('serial')
        renewal = ('최근 비교에서 Serial 변경 관측' if previous and previous != serial else
                   '최근 비교에서 Serial 변화 없음' if previous else '비교 이력 없음')
        evidence = {**cert, 'notBefore': begin.isoformat(), 'notAfter': end.isoformat(),
                    'remaining_days': round(days,2), 'policy': policy, 'warn_days': warn, 'fail_days': fail,
                    'renewal_evidence': renewal, 'previous_checked_at': match, 'scheduled_renewal': 'UNKNOWN',
                    'rotation_anomaly': 'UNKNOWN (만료 임계치와 갱신 실패는 별개)'}
        a.add(area, component, severity, evidence, f'{target} #{index}',
              '유효기간 임계치 초과 또는 아직 유효하지 않음' if severity != 'PASS' else '',
              '인증 및 TLS 서비스 연결에 영향 가능' if severity != 'PASS' else '',
              '관리 주체, Operator 상태, 시간 동기화 및 공개 인증서 체인 확인' if severity != 'PASS' else '')


def tls_leaf(a, host, port):
    if not DNS.fullmatch(host) or not 1 <= port <= 65535:
        raise QueryError('TLS 대상 형식 오류')
    a.transport.limit()
    if a.transport.fixture is not None:
        raise QueryError('fixture에서 TLS 연결 생략')
    try:
        context = ssl.create_default_context(cafile=a.policy['monitoring_ca_file'] or None)
        with socket.create_connection((host, port), timeout=a.policy['timeout_seconds']) as remote:
            with context.wrap_socket(remote, server_hostname=host) as secured:
                der = secured.getpeercert(binary_form=True)
        return ssl.DER_cert_to_PEM_cert(der)
    except (OSError, ValueError):
        raise QueryError('TLS 검증 또는 공개 인증서 조회 실패') from None


def tls_discovery(a):
    area = 'certificates'
    endpoints = []
    if a.transport.fixture is not None:
        return set()
    api = a.read(area, 'Kube API TLS 대상', lambda: a.transport.oc('whoami', '--show-server'), store=False)
    if api:
        try:
            url = urlsplit(api.strip())
            if url.scheme == 'https' and url.hostname and not url.username:
                endpoints.append(('Kube API Server', url.hostname, url.port or 443))
        except ValueError:
            a.add(area, 'Kube API TLS 대상', 'UNKNOWN', 'API URL 형식 오류')
    for component, route, ns in [('OAuth','oauth-openshift','openshift-authentication'),
                                 ('Monitoring','thanos-querier','openshift-monitoring')]:
        target = a.read(area, component + ' TLS Route', lambda: a.transport.route(route, ns), store=False)
        if target:
            endpoints.append((component, urlsplit(target).hostname, 443))
    verified = set()
    for component, host, port in endpoints:
        cert = a.read(area, component + ' TLS', lambda: tls_leaf(a, host, port), store=False)
        if cert:
            emit(a, component, f'{host}:{port}', cert, '서비스 엔드포인트 리프. 갱신 주체는 구성에 따름')
            verified.add(component)
            if component == 'OAuth':
                emit(a, 'Ingress Router', f'{host}:{port}', cert,
                     'OAuth Route에 표시된 리프. 전체 Ingress 인증서는 별도 확인')
    return verified


def approved_kubelet_certs(a):
    from cluster import linux
    from nodes import ssh

    for item in linux(a.nodes):
        node = named(item)
        if node not in a.ssh_inventory:
            continue
        for component, path in [('Kubelet Client','/var/lib/kubelet/pki/kubelet-client-current.pem'),
                                 ('Kubelet Serving','/var/lib/kubelet/pki/kubelet-server-current.pem')]:
            command = ("awk '/^-----BEGIN CERTIFICATE-----/{p=1} p; "
                       "/^-----END CERTIFICATE-----/{p=0}' " + path)
            cert = a.read('certificates', component, lambda: ssh(a, node, command), store=False)
            if cert is not None:
                emit(a, component, f'{node}:{path}', cert, 'kubelet CSR 및 클러스터 signer 정책 확인')


def certificates(a):
    area = 'certificates'
    verified_policy = any(str(getattr(a, 'version', '')).startswith(version + '.') for version in POLICIES['documented_versions'])
    sources = [(component, kind, ns, name, field, policy if verified_policy else '버전별 정책 미확인')
               for component, kind, ns, name, field, policy in POLICIES['defaults']]
    # Only an exact operator-approved lookup is permitted for Secret-backed public certs.
    sources.extend((entry['component'], entry['kind'], entry['namespace'], entry['name'],
                    entry['field'], '고객사 관리 정책 확인 필요') for entry in a.cert_inventory)
    queried = tls_discovery(a)
    approved_kubelet_certs(a)
    for component, kind, ns, name, field, policy in sources:
        target = f'{ns}/{name}:{field}'
        if not DNS.fullmatch(ns) or not DNS.fullmatch(name) or not SAFE_FIELD.fullmatch(field) or kind not in ('secret','configmap'):
            a.add(area, component, 'UNKNOWN', '공개 인증서 경로 형식 오류', target)
            continue
        if kind == 'secret' and field not in ('tls.crt','ca.crt','etcd-peer.crt','etcd-serving.crt','etcd-client.crt',
                                               'etcd-metric.crt','kubelet-client.crt'):
            a.add(area, component, 'UNKNOWN', '허용 목록 외 공개 인증서 필드', target)
            continue
        queried.add(component)
        field_path = field.replace('.', r'\.')
        result = a.read(area, component, lambda: a.transport.oc('get', kind, name, '-n', ns,
                        '-o', 'jsonpath={.data.' + field_path + '}'), store=False)
        if result is not None:
            if kind == 'secret':
                try:
                    result = base64.b64decode(result, validate=True).decode('ascii')
                except (ValueError, UnicodeError):
                    result = ''
            emit(a, component, target, result, policy)
    for component, ns in POLICIES['candidates']:
        if component.startswith('Kubelet ') and any(ssh_node in {named(item) for item in a.nodes}
                                                   for ssh_node in a.ssh_inventory):
            continue
        if component not in queried:
            disabled = (component == 'Logging' and a.resources is not None and not any(
                'lokistacks.' in resource or 'clusterlogforwarders.' in resource for resource in a.resources))
            a.add(area, component, 'N/A' if disabled else 'UNKNOWN',
                  '선택적 Logging API 미설치' if disabled else '공개 인증서 위치 미확인. 승인된 정확한 소스가 필요', ns)
    items = a.get(area, 'certificatesigningrequests.certificates.k8s.io')
    if items is not None:
        for csr in items.get('items', []):
            all_types = {item.get('type') for item in csr.get('status', {}).get('conditions', []) if item.get('status') == 'True'}
            cert = csr.get('status', {}).get('certificate')
            severity = 'WARN' if 'Denied' in all_types or 'Failed' in all_types or not cert else 'PASS'
            a.add(area, 'CSR', severity, {'conditions': sorted(all_types),
                  'signer': csr.get('spec', {}).get('signerName'), 'issued': bool(cert)}, named(csr),
                  action='요청 주체·승인 정책 확인. 승인 또는 갱신 작업은 별도 절차')
            if cert:
                try:
                    decoded = base64.b64decode(cert, validate=True).decode('ascii')
                except (ValueError, UnicodeError):
                    decoded = ''
                emit(a, 'CSR 발급 인증서', named(csr), decoded, 'CSR 승인자 및 signer 정책에 따름')
