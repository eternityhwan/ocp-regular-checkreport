"""API discovery, cluster health, control-plane and optional operator checks."""
from core import named, QueryError, timestamp


def conditions(item):
    return {c.get('type'): c for c in item.get('status', {}).get('conditions', [])}


def condition_value(item, name):
    return conditions(item).get(name, {}).get('status')


def linux(nodes):
    return [n for n in nodes if n.get('metadata', {}).get('labels', {}).get('kubernetes.io/os',
            n.get('status', {}).get('nodeInfo', {}).get('operatingSystem')) == 'linux']


def preflight(a):
    area = 'preflight'
    for check, args in [('oc 버전', ('oc', 'version', '--client', '-o', 'json')),
                        ('Python 버전', ('python3', '--version')),
                        ('Ansible Core 버전', ('ansible-playbook', '--version')),
                        ('현재 Context', ('oc', 'config', 'current-context')),
                        ('인증 확인', ('oc', 'whoami')),
                        ('Kubernetes 및 OCP 버전', ('oc', 'version', '-o', 'json'))]:
        value = a.read(area, check, lambda args=args: a.transport.run(*args))
        if value is not None:
            a.add(area, check, 'PASS', value.strip().splitlines()[0][:300] if value.strip() else '응답 수신')
    for resource in ('nodes', 'pods', 'pods/log', 'nodes/proxy'):
        result = a.read(area, f'접근 권한 {resource}', lambda resource=resource: a.transport.oc(
            'auth', 'can-i', 'get' if '/' in resource else 'list', resource, '--all-namespaces'))
        if result is not None:
            a.add(area, '접근 권한', 'PASS' if result.strip() == 'yes' else 'UNKNOWN', result.strip(), resource)
    discovery = a.read(area, 'API 발견', lambda: a.transport.oc('api-resources', '-o', 'name'))
    if discovery is not None:
        a.resources = set(discovery.split())
        a.add(area, 'API 리소스 탐색', 'PASS', f'{len(a.resources)}종')
    node_data = a.get(area, 'nodes')
    a.nodes = node_data.get('items', []) if node_data is not None else []
    cv = a.get(area, 'clusterversions.config.openshift.io', 'version')
    if cv:
        cluster_id = cv.get('spec', {}).get('clusterID')
        if cluster_id:
            a.identity(cluster_id)
        version = cv.get('status', {}).get('desired', {}).get('version')
        a.version = version
        a.add(area, 'OCP 버전', 'PASS' if version else 'UNKNOWN', version or '버전 없음')
    if a.nodes:
        masters = workers = infra = 0
        control_workers = 0
        for n in a.nodes:
            labels = n.get('metadata', {}).get('labels', {})
            roles = sorted(k.split('/', 1)[1] for k in labels if k.startswith('node-role.kubernetes.io/'))
            control = any(role in roles for role in ('master', 'control-plane'))
            masters += control
            workers += 'worker' in roles
            infra += 'infra' in roles
            control_workers += control and 'worker' in roles
            info = n.get('status', {}).get('nodeInfo', {})
            os_name = info.get('osImage') or ''
            distribution = ('RHCOS' if 'CoreOS' in os_name else 'RHEL' if 'Red Hat Enterprise Linux' in os_name else
                            '기타' if os_name else 'UNKNOWN')
            a.add(area, '노드 역할·OS', 'PASS' if info.get('osImage') else 'UNKNOWN',
                  {'roles': roles, 'distribution': distribution, 'os': os_name, 'kernel': info.get('kernelVersion')}, named(n))
        topology = ('SNO' if len(a.nodes) == masters == 1 else
                    'Compact' if len(a.nodes) == masters == control_workers == 3 else
                    '일반' if masters and len(a.nodes) > masters else 'UNKNOWN')
        a.add(area, '토폴로지', 'UNKNOWN' if topology == 'UNKNOWN' else 'PASS',
              f'{topology} · Master {masters}, Worker {workers}, Infra {infra}, Linux {len(linux(a.nodes))}')
    else:
        a.add(area, '토폴로지', 'UNKNOWN', '노드 목록 미확인')
    for service in ('thanos-querier', 'prometheus-k8s'):
        route = a.read(area, service, lambda service=service: a.transport.route(service, 'openshift-monitoring'),
                       store=False)
        if route:
            result = a.read(area, service + ' API', lambda: a.transport.http(route, '/api/v1/query', {'query': 'vector(1)'}),
                            store=False)
            if isinstance(result, dict):
                good = result.get('status') == 'success'
                a.add(area, service + ' API', 'PASS' if good else 'UNKNOWN', '인증 및 TLS 조회' if good else '응답 미확인')
                if good and not a.route:
                    a.route = route


def check_conditions(a, area, label, item, good='Available', bad=('Degraded',), progressing=('Progressing',)):
    state = conditions(item)
    failing = [key for key in bad if state.get(key, {}).get('status') == 'True']
    pending = [key for key in progressing if state.get(key, {}).get('status') == 'True']
    available = state.get(good, {}).get('status')
    level = ('FAIL' if failing else 'WARN' if good == 'Updated' and pending else
             'FAIL' if available == 'False' else 'WARN' if pending else 'PASS' if available == 'True' else 'UNKNOWN')
    evidence = {key: {k: value.get(k) for k in ('status', 'reason', 'message', 'lastTransitionTime')}
                for key, value in state.items()}
    a.add(area, label, level, evidence, named(item), 'Condition에 기록된 사유 확인' if level != 'PASS' else '',
          '관련 컨트롤러 및 의존 기능 영향 가능' if level == 'FAIL' else '',
          '상태 전이 시각 및 의존 Operator 확인' if level in ('FAIL', 'WARN') else '')


def cluster(a):
    area = 'cluster'
    cv = a.get(area, 'clusterversions.config.openshift.io', 'version')
    if cv:
        check_conditions(a, area, 'ClusterVersion', cv, bad=('Failing', 'Degraded'))
        a.add(area, '업그레이드 이력', 'PASS' if cv.get('status', {}).get('history') else 'UNKNOWN',
              cv.get('status', {}).get('history', [])[:10])
    for resource, good, bad in [('clusteroperators.config.openshift.io', 'Available', ('Degraded',)),
                                ('machineconfigpools.machineconfiguration.openshift.io', 'Updated',
                                 ('Degraded', 'NodeDegraded', 'RenderDegraded'))]:
        response = a.get(area, resource)
        if response is not None:
            for item in response.get('items', []):
                check_conditions(a, area, resource, item, good, bad, ('Updating', 'Progressing'))
    current_key = 'machineconfiguration.openshift.io/currentConfig'
    desired_key = 'machineconfiguration.openshift.io/desiredConfig'
    for node in a.nodes:
        annotation = node.get('metadata', {}).get('annotations', {})
        current, desired = annotation.get(current_key), annotation.get(desired_key)
        ready = condition_value(node, 'Ready')
        a.add(area, 'Node Ready', {'True': 'PASS', 'False': 'FAIL'}.get(ready, 'UNKNOWN'),
              {'Ready': ready, 'SchedulingDisabled': bool(node.get('spec', {}).get('unschedulable'))}, named(node))
        state = annotation.get('machineconfiguration.openshift.io/state')
        a.add(area, 'MachineConfig 적용', 'FAIL' if state == 'Degraded' else
              'UNKNOWN' if not current or not desired else 'PASS' if current == desired and state == 'Done' else 'WARN',
              {'current': current, 'desired': desired, 'state': state}, named(node))
    events = a.get(area, 'events')
    if events is not None:
        grouped = {}
        for event in events.get('items', []):
            if event.get('type') != 'Warning':
                continue
            target = event.get('involvedObject', {})
            key = (target.get('namespace'), target.get('name'), event.get('reason'))
            stamp = event.get('lastTimestamp') or event.get('series', {}).get('lastObservedTime') or event.get('eventTime')
            if key not in grouped:
                grouped[key] = {'count': 0, 'last': '', 'message': ''}
            record = grouped[key]
            record['count'] += event.get('series', {}).get('count') or event.get('count') or 1
            if stamp and stamp >= record['last']:
                record.update(last=stamp, message=event.get('message', ''))
        if not grouped:
            a.add(area, 'Warning Events', 'PASS', '조회 범위 내 Warning Event 없음')
        from datetime import timedelta
        recent_limit = a.moment - timedelta(hours=a.policy['log_hours'])
        for (ns, name, reason), evidence in sorted(grouped.items(), key=lambda item: item[1]['last'], reverse=True)[:100]:
            last = timestamp(evidence['last'])
            level = 'UNKNOWN' if last is None else 'WARN' if last >= recent_limit else 'PASS'
            a.add(area, 'Warning Event ' + str(reason), level, evidence, '/'.join(filter(None, (ns, name))),
                  impact='이력 기반 신호. 현재 장애 여부는 확인 필요', action='리소스 상태 및 이벤트 최신성을 확인')
    alert_route = a.read(area, 'Alertmanager Route', lambda: a.transport.route('alertmanager-main', 'openshift-monitoring'),
                         store=False)
    if alert_route:
        alerts = a.read(area, 'Alertmanager 활성 알림',
                        lambda: a.transport.http(alert_route, '/api/v2/alerts',
                                                 {'active': 'true', 'silenced': 'false', 'inhibited': 'false'}),
                        store=False)
        if isinstance(alerts, list):
            if not alerts:
                a.add(area, '활성 Alertmanager 알림', 'PASS', '활성 알림 없음')
            for alert in alerts:
                labels = alert.get('labels', {})
                a.add(area, 'Alertmanager', 'WARN', {'labels': labels, 'startsAt': alert.get('startsAt'),
                      'description': alert.get('annotations', {}).get('description')}, labels.get('alertname', ''))


CONTROL = {
    'openshift-etcd': 'ETCD', 'openshift-kube-apiserver': 'Kube API Server',
    'openshift-apiserver': 'OpenShift API Server', 'openshift-kube-scheduler': 'Scheduler',
    'openshift-kube-controller-manager': 'Controller Manager', 'openshift-authentication': 'OAuth',
}
STATIC = {'kubeapiservers.operator.openshift.io', 'kubecontrollermanagers.operator.openshift.io',
          'kubeschedulers.operator.openshift.io', 'etcds.operator.openshift.io'}


def pod_ready(item):
    status = item.get('status', {})
    if item.get('metadata', {}).get('deletionTimestamp') or status.get('phase') == 'Succeeded':
        return 'N/A'
    return 'PASS' if condition_value(item, 'Ready') == 'True' else (
        'FAIL' if status.get('phase') in ('Failed', 'Running') and condition_value(item, 'Ready') == 'False'
        else 'WARN' if status.get('phase') == 'Pending' else 'UNKNOWN')


def control_plane(a):
    area = 'control_plane'
    ready = a.read(area, 'API /readyz', lambda: a.transport.oc('get', '--raw=/readyz?verbose'), store=False)
    if ready is not None:
        a.add(area, 'API /readyz', 'PASS' if 'readyz check passed' in ready or ready.strip() == 'ok' else 'UNKNOWN',
              ready[:4000])
    pods = a.get(area, 'pods')
    if pods is not None:
        present = set()
        for item in pods.get('items', []):
            ns = item.get('metadata', {}).get('namespace')
            if ns not in CONTROL:
                continue
            status = pod_ready(item)
            if status == 'N/A':
                continue
            name = item.get('metadata', {}).get('name', '')
            present.add(ns)
            a.add(area, CONTROL[ns] + ' Pod', status, item.get('status', {}).get('phase'), named(item))
            if ns in ('openshift-kube-apiserver', 'openshift-apiserver') and name.startswith(('kube-apiserver-', 'apiserver-')):
                containers = item.get('spec', {}).get('containers', [])
                container = next((c['name'] for c in containers if c.get('name') in ('kube-apiserver', 'openshift-apiserver', 'apiserver')), None)
                if container:
                    from nodes import analyze_logs
                    output = a.read(area, named(item), lambda: a.transport.oc('logs', name, '-n', ns, '-c', container,
                                    '--timestamps', f'--since={a.policy["log_hours"]}h', f'--tail={a.policy["log_lines"]}'),
                                    store=False)
                    if output is not None:
                        analyze_logs(a, area, named(item), container, output, status, 'oc logs')
        for ns in CONTROL.keys() - present:
            a.add(area, CONTROL[ns] + ' Pod', 'UNKNOWN', '대상 Pod 미확인', ns)
    for resource in sorted(STATIC):
        if a.resources is not None and resource not in a.resources:
            a.add(area, resource, 'N/A', '발견된 API 없음')
            continue
        item = a.get(area, resource, 'cluster')
        if item:
            state = item.get('status', {})
            statuses = state.get('nodeStatuses', [])
            revisions = {row.get('currentRevision') for row in statuses if row.get('currentRevision') is not None}
            targets = {row.get('targetRevision') for row in statuses if row.get('targetRevision')}
            expected = state.get('latestAvailableRevision')
            level = 'UNKNOWN' if not revisions else 'WARN' if len(revisions) > 1 or targets or (
                expected is not None and revisions != {expected}) else 'PASS'
            a.add(area, 'Static Pod Revision', level, {'nodes': statuses, 'expected': expected}, resource,
                  '롤아웃 진행 또는 revision 적용 지연' if level == 'WARN' else '',
                  action='Operator Progressing 및 노드별 revision 비교')
    metrics = [
        ('ETCD 리더 및 멤버별 관측', 'etcd_server_has_leader', lambda v: 'FAIL' if v == 0 else 'PASS'),
        ('ETCD DB Size', 'etcd_mvcc_db_total_size_in_bytes',
         lambda v: 'WARN' if v >= a.policy['etcd_db_warn_bytes'] else 'PASS'),
        ('ETCD Commit p99 (s)', 'histogram_quantile(0.99, sum by(instance,le) '
         '(rate(etcd_disk_backend_commit_duration_seconds_bucket[5m])))',
         lambda v: 'WARN' if v >= a.policy['etcd_commit_warn_seconds'] else 'PASS'),
        ('ETCD Leader Change', f'increase(etcd_server_leader_changes_seen_total[{a.policy["log_hours"]}h])',
         lambda v: 'WARN' if v > 0 else 'PASS'),
        ('ETCD Proposal 실패', f'increase(etcd_server_proposals_failed_total[{a.policy["log_hours"]}h])',
         lambda v: 'WARN' if v > 0 else 'PASS'),
    ]
    from nodes import metric_value
    for label, query, classify in metrics:
        for series in a.query(area, label, query) or []:
            value = metric_value(series)
            a.add(area, label, classify(value) if value is not None else 'UNKNOWN', value, series.get('metric', {}).get('instance', ''))
    a.add(area, 'ETCD Alarm 및 공식 멤버 목록', 'UNKNOWN', '직접 etcdctl 세션은 기본 수집 범위 밖. Pod 및 시계열은 별도 표시')


OPTIONAL = {
    'clusterserviceversions.operators.coreos.com': 'CSV', 'subscriptions.operators.coreos.com': 'Subscription',
    'installplans.operators.coreos.com': 'InstallPlan',
    'nmstates.nmstate.io': 'NMState', 'nodenetworkconfigurationpolicies.nmstate.io': 'NNCP',
    'nodenetworkconfigurationenactments.nmstate.io': 'NNCE',
    'metallbs.metallb.io': 'MetalLB', 'ipaddresspools.metallb.io': 'MetalLB IPAddressPool', 'bgppeers.metallb.io': 'MetalLB BGPPeer',
    'argocds.argoproj.io': 'GitOps', 'lokistacks.loki.grafana.com': 'LokiStack',
    'clusterlogforwarders.observability.openshift.io': 'ClusterLogForwarder',
    'clusterlogforwarders.logging.openshift.io': 'Legacy ClusterLogForwarder',
    'prometheuses.monitoring.coreos.com': 'Prometheus', 'alertmanagers.monitoring.coreos.com': 'Alertmanager',
    'imagedigestmirrorsets.config.openshift.io': 'IDMS', 'imagetagmirrorsets.config.openshift.io': 'ITMS',
    'imagecontentsourcepolicies.operator.openshift.io': 'ICSP',
}
NETWORK = {'networks.operator.openshift.io': 'Network Operator/CNI',
           'dnses.operator.openshift.io': 'DNS Operator',
           'ingresscontrollers.operator.openshift.io': 'IngressController',
           'configs.imageregistry.operator.openshift.io': 'Image Registry'}


def network_operators(a):
    area = 'network_operators'
    for resource, label in {**NETWORK, **OPTIONAL}.items():
        if a.resources is not None and resource not in a.resources:
            a.add(area, label, 'N/A' if resource in OPTIONAL else 'UNKNOWN', '발견된 API 없음')
            continue
        response = a.get(area, resource)
        if response is None:
            continue
        items = response.get('items', [])
        if not items:
            a.add(area, label, 'N/A' if resource in OPTIONAL else 'UNKNOWN', '대상 리소스 없음')
        for item in items:
            spec = item.get('spec', {})
            phase = item.get('status', {}).get('phase')
            if phase and label in ('CSV', 'InstallPlan'):
                success = 'Succeeded' if label == 'CSV' else 'Complete'
                a.add(area, label, 'FAIL' if phase == 'Failed' else 'PASS' if phase == success else 'WARN',
                      {'phase': phase, 'reason': item.get('status', {}).get('reason')}, named(item))
            elif label == 'Image Registry' and spec.get('managementState') == 'Removed':
                a.add(area, label, 'N/A', '구성이 Removed로 설정됨', named(item))
            elif conditions(item):
                state = conditions(item)
                if label == 'Subscription':
                    bad = ('CatalogSourcesUnhealthy', 'ResolutionFailed', 'InstallPlanFailed', 'BundleUnpackFailed')
                    warnings = ('InstallPlanPending', 'InstallPlanMissing')
                    active = [key for key in (*bad, *warnings) if state.get(key, {}).get('status') == 'True']
                    level = 'FAIL' if set(active) & set(bad) else 'WARN' if active else 'PASS'
                    a.add(area, label, level, {'conditions': state, 'installedCSV': item.get('status', {}).get('installedCSV')},
                          named(item), action='CatalogSource, InstallPlan 승인 상태 및 CSV를 확인')
                else:
                    positive = 'Ready' if 'Ready' in state and 'Available' not in state else 'Available'
                    check_conditions(a, area, label, item, good=positive,
                                     bad=('Degraded', 'Failing', 'ResolutionFailed', 'InstallPlanFailed'))
            else:
                a.add(area, label, 'UNKNOWN' if label in NETWORK.values() else 'PASS',
                      {'존재': True, 'networkType': spec.get('defaultNetwork', {}).get('type'),
                       'mirrors': spec.get('imageDigestMirrors') or spec.get('imageTagMirrors') or
                       spec.get('repositoryDigestMirrors')}, named(item))
    pods = a.get(area, 'pods')
    if pods is not None:
        for pod in pods.get('items', []):
            ns, _, name = named(pod).partition('/')
            if ns in {'openshift-dns', 'openshift-ingress', 'openshift-ovn-kubernetes', 'openshift-sdn',
                      'openshift-image-registry', 'openshift-monitoring', 'openshift-logging', 'metallb-system'}:
                status = pod_ready(pod)
                if status != 'N/A':
                    a.add(area, '네트워크·운영 구성요소 Pod', status, pod.get('status', {}).get('phase'), f'{ns}/{name}')
