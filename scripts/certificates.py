"""Read public certificate fields only. Never list Secrets or read a private key."""
import base64
import json
import re
import socket
import ssl
from datetime import datetime, timedelta, timezone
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


def emit(a, component, target, value, policy, source='current', metadata=None):
    area = 'certificates'
    entries = PEM_CERT.findall(value or '')
    if not entries:
        a.add(area, component, 'UNKNOWN', '공개 PEM 인증서 파싱 실패 또는 필드 없음', target)
    valid_bundle_members = 0
    for index, pem in enumerate(entries, 1):
        cert = a.read(area, target, lambda: fields(a, pem), store=False)
        if not cert:
            continue
        begin, end = cert['notBefore'], cert['notAfter']
        remaining = end - a.moment
        lifetime = end - begin
        short = timedelta(0) < lifetime <= timedelta(hours=25)
        target_id = f'{target} #{index}'
        serial = cert.get('serial')
        observations = []
        for history in a.history:
            observed = timestamp(history.get('started_at'))
            if observed and observed < a.moment:
                for row in history.get('checks', []):
                    previous = row.get('evidence')
                    if (row.get('area') == area and row.get('check') == component and row.get('target') == target_id
                            and isinstance(previous, dict) and previous.get('subject') == cert.get('subject')):
                        observations.append((observed, previous.get('serial')))
        previous = max(observations, key=lambda item: item[0]) if observations else None
        rotation = '미확인'
        fraction = policy.get('rotation_fraction') if isinstance(policy, dict) else None
        overrides = a.policy['certificate_overrides'].get(component, {})
        warn = overrides.get('warn_days', a.policy['certificate_warn_days'])
        invalid = remaining <= timedelta(0) or begin > a.moment
        if source == 'bundle' and not invalid:
            valid_bundle_members += 1
        if source == 'csr':
            severity, reason = 'N/A', 'CSR 발급 이력. 현재 사용 여부 미확인'
            if short:
                reason += ' · 단기 발급'
            if ('CN=system:ovn-node:' in cert.get('subject', '') and
                    (metadata or {}).get('signer') == 'kubernetes.io/kube-apiserver-client'):
                policy = {'rotation': 'OVN 노드 클라이언트 자동 갱신 구현. 현재 배포 설정 및 적용 증거 미확인',
                          'reference': POLICIES['ovn_reference']}
        elif invalid and source == 'current':
            severity, reason = 'FAIL', '현재 소스의 인증서가 만료되었거나 아직 유효하지 않음'
        elif invalid and source == 'bundle':
            severity, reason = 'N/A', 'CA 번들의 유효기간 외 항목. 현재 사용 여부 미확인'
        elif source == 'configured' or not isinstance(policy, dict) or (short and fraction is None):
            severity, reason = 'UNKNOWN', '이 인증서 소스의 공식 갱신 정책 미확인'
        else:
            due = begin + lifetime * fraction if fraction else None
            unchanged = previous and serial and previous[1] == serial
            overdue = (source == 'current' and due and unchanged and previous[0] >= due
                       and a.moment - previous[0] >= lifetime * 0.05)
            near = remaining <= (lifetime * 0.1 if short else timedelta(days=warn))
            if overdue:
                severity, reason, rotation = 'WARN', '예상 갱신 시점 이후 반복 조회에서 동일 Serial 관측', '지연 의심'
            elif near and source == 'current':
                severity, reason = 'WARN', '유효기간 만료 임박'
            else:
                severity, reason = 'PASS', '유효기간 내'
        if previous and previous[1] and previous[1] != serial:
            rotation = '이전 비교에서 Serial 변경 관측'
        evidence = {**cert, 'notBefore': begin.isoformat(), 'notAfter': end.isoformat(),
                    'remaining_days': round(remaining.total_seconds()/86400, 4),
                    'lifetime_hours': round(lifetime.total_seconds()/3600, 2), 'short_lived': short,
                    'policy': policy, 'source': source, 'assessment': reason, 'rotation': rotation,
                    'previous_checked_at': previous[0].isoformat() if previous else None,
                    **(metadata or {})}
        a.add(area, component, severity, evidence, target_id, reason,
              action='공개 인증서 Serial과 담당 Operator 상태, signer/승인 이력, 노드 시각을 대조합니다.'
              if severity in ('FAIL', 'WARN', 'UNKNOWN') else '',
              commands=['oc get co', 'oc get csr'] if severity in ('FAIL', 'WARN', 'UNKNOWN') else ())

    if source == 'bundle' and entries and not valid_bundle_members:
        a.add(area, component + ' 신뢰 번들', 'WARN', '소스에서 현재 유효한 CA 항목을 확인하지 못함', target,
              action='담당 Operator의 신뢰 번들, 현재 signer 및 노드 시각을 확인합니다.')


def documented_policy(a, component):
    version = '.'.join(str(getattr(a, 'version', '')).split('.')[:2])
    if version in POLICIES['documented_versions'] and component in POLICIES['policies']:
        return {**POLICIES['policies'][component], 'reference': POLICIES['reference'].replace('/4.22/', f'/{version}/')}
    return '공식 갱신 정책 미확인'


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
    except ssl.SSLCertVerificationError as exc:
        if exc.verify_code in (9, 10):
            a.add('certificates', 'TLS 인증서 유효기간', 'FAIL', '검증된 TLS 연결에서 상대 체인의 유효기간 오류',
                  f'{host}:{port}', action='엔드포인트 운영자에게 제공 체인과 노드 시각 확인을 요청합니다.')
            return None
        raise QueryError('TLS 신뢰 체인 검증 실패') from None
    except TimeoutError:
        raise QueryError('조회 시간 초과') from None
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

    targets = linux(a.nodes)
    for index, item in enumerate(targets):
        node = named(item)
        a.progress('certificates', node, index, len(targets))
        if node not in a.ssh_inventory:
            continue
        for component, path in [('Kubelet Client','/var/lib/kubelet/pki/kubelet-client-current.pem'),
                                 ('Kubelet Serving','/var/lib/kubelet/pki/kubelet-server-current.pem')]:
            command = ("awk '/^-----BEGIN CERTIFICATE-----/{p=1} p; "
                       "/^-----END CERTIFICATE-----/{p=0}' " + path)
            cert = a.read('certificates', component, lambda: ssh(a, node, command), store=False)
            if cert is not None:
                emit(a, component, f'{node}:{path}', cert, documented_policy(a, component))


def certificates(a):
    area = 'certificates'
    sources = [(component, kind, ns, name, field, documented_policy(a, component), 'bundle')
               for component, kind, ns, name, field, _ in POLICIES['defaults']]
    # Only an exact operator-approved lookup is permitted for Secret-backed public certs.
    sources.extend((entry['component'], entry['kind'], entry['namespace'], entry['name'],
                    entry['field'], '고객사 관리 정책 확인 필요', 'configured') for entry in a.cert_inventory)
    queried = tls_discovery(a)
    approved_kubelet_certs(a)
    for component, kind, ns, name, field, policy, source in sources:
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
            emit(a, component, target, result, policy, source)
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
            spec = csr.get('spec', {})
            details = {'conditions': sorted(all_types), 'signer': spec.get('signerName'), 'issued': bool(cert),
                       'requested_seconds': spec.get('expirationSeconds'), 'requester': spec.get('username'),
                       'requested_at': csr.get('metadata', {}).get('creationTimestamp')}
            a.add(area, 'CSR', 'N/A', details, named(csr), kind='csr',
                  action='현재 장애와 연관된 요청인지 확인 후 승인자 및 signer 상태를 확인합니다.')
            if cert:
                try:
                    decoded = base64.b64decode(cert, validate=True).decode('ascii')
                except (ValueError, UnicodeError):
                    decoded = ''
                emit(a, 'CSR 발급 인증서', named(csr), decoded, '발급 이력의 공식 갱신 정책 미확인', 'csr', details)
    if any(isinstance(row['evidence'], dict) and row['evidence'].get('source') == 'csr'
           and 'CN=system:ovn-node:' in row['evidence'].get('subject', '') for row in a.rows):
        a.add(area, 'OVN 노드 클라이언트 현재 인증서', 'UNKNOWN',
              '현재 로드된 인증서와 OCP 배포의 갱신 설정 미확인', 'openshift-ovn-kubernetes',
              action='ovnkube-node 인증서 경로와 현재 Serial을 확인하고 CSR 발급 이력 및 노드 로그와 대조합니다.',
              commands=['oc -n openshift-ovn-kubernetes get daemonset ovnkube-node', 'oc get csr'])
