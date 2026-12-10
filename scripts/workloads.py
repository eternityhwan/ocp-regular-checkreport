"""Workload availability, restart deltas and PVC capacity observations."""
from collections import defaultdict
from statistics import median

from core import named, timestamp
from nodes import metric_value

POD_TOP = {
    'CPU 상위 Pod (cores)': 'topk(5, sum by(namespace,pod) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m])))',
    'Memory 상위 Pod (bytes)': 'topk(5, sum by(namespace,pod) (container_memory_working_set_bytes{container!="",container!="POD"}))',
}
PVC_USED = 'max by(namespace,persistentvolumeclaim) (kubelet_volume_stats_used_bytes)'
PVC_CAPACITY = 'max by(namespace,persistentvolumeclaim) (kubelet_volume_stats_capacity_bytes)'


def workload(a):
    area = 'workload'
    prior = a.history[-1].get('restarts', {}) if a.history else {}
    pods = a.get(area, 'pods')
    if pods is not None:
        healthy = 0
        ignored = 0
        for item in pods.get('items', []):
            meta, state = item.get('metadata', {}), item.get('status', {})
            phase = state.get('phase')
            if phase == 'Succeeded' or meta.get('deletionTimestamp'):
                ignored += 1
                continue
            reasons = {state.get('reason')} - {None}
            changes = []
            containers = state.get('initContainerStatuses', []) + state.get('containerStatuses', [])
            for c in containers:
                current = c.get('state', {})
                reasons.update(x.get('reason') for x in (current.get('waiting', {}), current.get('terminated', {}),
                               c.get('lastState', {}).get('terminated', {})) if x.get('reason') and x.get('reason') != 'Completed')
                key = f'{meta.get("uid")}/{c.get("name")}'
                count = c.get('restartCount')
                if meta.get('uid') and isinstance(count, int):
                    a.restarts[key] = count
                    if key in prior and count > prior[key]:
                        changes.append(f'{c["name"]} +{count-prior[key]}')
            if phase in ('Pending', 'Failed') or reasons & {
                    'CrashLoopBackOff', 'ImagePullBackOff', 'ErrImagePull', 'OOMKilled', 'Evicted',
                    'CreateContainerConfigError', 'CreateContainerError'} or changes:
                a.add(area, 'Pod 상태', 'FAIL' if phase == 'Failed' or 'CrashLoopBackOff' in reasons else 'WARN',
                      {'phase': phase, 'reasons': sorted(reasons), 'restart_increase': changes}, named(item),
                      '컨테이너 상태 사유 및 최근 재시작 근거', 'Pod 준비·워킹셋 가용성 저하 가능',
                      'Pod Events 및 해당 컨테이너의 이전 로그 확인',
                      (f'oc describe pod -n {meta.get("namespace")} {meta.get("name")}',))
            elif phase == 'Running':
                ready = next((c.get('status') for c in state.get('conditions', []) if c.get('type') == 'Ready'), None)
                if ready == 'True':
                    healthy += 1
                else:
                    a.add(area, 'Pod Ready', 'WARN' if ready == 'False' else 'UNKNOWN',
                          f'Running, Ready={ready or "미확인"}', named(item))
            else:
                a.add(area, 'Pod 상태', 'UNKNOWN', phase, named(item))
        a.add(area, 'Pod 요약', 'PASS', {'running': healthy, '완료·삭제 중 제외': ignored})
        if not prior:
            a.add(area, '재시작 증가량 기준 이력', 'UNKNOWN', '이전 실행의 동일 Pod UID·컨테이너 이력 없음')
    for resource in ('deployments.apps', 'statefulsets.apps', 'daemonsets.apps'):
        response = a.get(area, resource)
        if response is None:
            continue
        good = 0
        for item in response.get('items', []):
            state, spec = item.get('status', {}), item.get('spec', {})
            wanted = state.get('desiredNumberScheduled') if resource.startswith('daemon') else spec.get('replicas', 1)
            available = state.get('numberAvailable', state.get('numberReady')) if resource.startswith('daemon') else (
                state.get('availableReplicas', state.get('readyReplicas')))
            generation = item.get('metadata', {}).get('generation')
            if wanted is not None and state.get('observedGeneration') == generation and available is None:
                available = 0
            status = ('UNKNOWN' if wanted is None or available is None else 'WARN' if available < wanted or
                      (generation is not None and (state.get('observedGeneration') or 0) < generation) else 'PASS')
            if status != 'PASS':
                a.add(area, resource, status, {'desired': wanted, 'available': available}, named(item),
                      action='rollout 상태, Pod Ready 및 Scheduling Event 확인')
            else:
                good += 1
        a.add(area, resource + ' 요약', 'PASS', f'가용 {good}/{len(response.get("items", []))}')
    for label, promql in POD_TOP.items():
        for series in a.query(area, label, promql) or []:
            labels = series.get('metric', {})
            value = metric_value(series)
            a.add(area, label, 'PASS' if value is not None else 'UNKNOWN', value,
                  f'{labels.get("namespace","")}/{labels.get("pod","")}')


def volume_values(a, label, query):
    result = {}
    for series in a.query('storage', label, query) or []:
        labels = series.get('metric', {})
        if 'namespace' in labels and 'persistentvolumeclaim' in labels:
            result[f'{labels["namespace"]}/{labels["persistentvolumeclaim"]}'] = metric_value(series)
    return result


def forecast(a, uid, capacity, current):
    points = []
    for history in a.history:
        at = timestamp(history.get('started_at'))
        if not at:
            continue
        for sample in history.get('pvc', []):
            if sample.get('uid') == uid and sample.get('capacity') == capacity:
                points.append((at.timestamp(), sample['used']))
    points.append((a.moment.timestamp(), current))
    points = sorted(dict(points).items())
    min_span = a.policy['pvc_forecast_min_days'] * 86400
    if len(points) < 3 or points[-1][0]-points[0][0] < min_span:
        return {'estimate': 'UNKNOWN', 'reason': '동일 UID·용량의 시계열 부족', 'samples': len(points)}
    rates = [(y2-y1)/(x2-x1) for (x1,y1),(x2,y2) in zip(points,points[1:])]
    rate = median(rates)
    if rate <= 0 or sum(r > 0 for r in rates) < len(rates) * 0.75:
        return {'estimate': 'UNKNOWN', 'reason': '일관된 증가 추세 미확인', 'samples': len(points)}
    return {'days_to_full': round(max(0, capacity-current)/rate/86400, 2),
            'bytes_per_day': round(rate * 86400), 'samples': len(points), 'method': '관측 구간 기울기 중앙값 외삽'}


def storage(a):
    area = 'storage'
    for resource in ('persistentvolumes', 'storageclasses.storage.k8s.io', 'volumeattachments.storage.k8s.io',
                     'csidrivers.storage.k8s.io'):
        response = a.get(area, resource)
        if response is None:
            continue
        for item in response.get('items', []):
            state = item.get('status', {})
            phase = state.get('phase')
            if resource == 'persistentvolumes':
                level = ('FAIL' if phase == 'Failed' else 'WARN' if phase in ('Released', 'Pending') else
                         'PASS' if phase in ('Available', 'Bound') else 'UNKNOWN')
            elif resource.startswith('volumeattachments'):
                level = ('FAIL' if state.get('attachError') else 'WARN' if state.get('detachError') or
                         state.get('attached') is False else 'PASS' if state.get('attached') is True else 'UNKNOWN')
            else:
                level = 'PASS'
            a.add(area, resource, level, {'phase': phase, 'attachError': state.get('attachError'),
                  'detachError': state.get('detachError'), 'attached': state.get('attached'), 'provisioner': item.get('provisioner')}, named(item))
    claims = a.get(area, 'persistentvolumeclaims')
    if claims is None:
        return
    used = volume_values(a, 'PVC 사용 바이트', PVC_USED)
    capacity = volume_values(a, 'PVC 용량 바이트', PVC_CAPACITY)
    for item in claims.get('items', []):
        name = named(item)
        uid = item.get('metadata', {}).get('uid')
        state = item.get('status', {}).get('phase')
        a.add(area, 'PVC 상태', 'PASS' if state == 'Bound' else 'WARN' if state == 'Pending' else
              'FAIL' if state == 'Lost' else 'UNKNOWN', state, name)
        if used.get(name) is None or not capacity.get(name) or used[name] < 0 or capacity[name] <= 0:
            a.add(area, 'PVC 사용률', 'UNKNOWN', '파일시스템 사용량/용량 시계열 없음', name)
            continue
        percent = 100*used[name]/capacity[name]
        trend = forecast(a, uid, capacity[name], used[name]) if uid else {'estimate': 'UNKNOWN'}
        if uid:
            a.pvc.append({'uid': uid, 'used': used[name], 'capacity': capacity[name]})
        a.add(area, 'PVC 사용률', 'WARN' if percent >= a.policy['pvc_warn_percent'] else 'PASS',
              {'percent': round(percent, 2), 'used': used[name], 'capacity': capacity[name], 'trend': trend},
              name, impact='용량 고갈 시 쓰기 실패 가능', action='볼륨 증가 원인 및 확장 조건 확인')
    events = a.get(area, 'events')
    if events is not None:
        related = defaultdict(int)
        for event in events.get('items', []):
            reason = event.get('reason', '')
            if reason in ('FailedAttachVolume', 'FailedMount', 'ProvisioningFailed', 'VolumeResizeFailed'):
                target = event.get('involvedObject', {})
                related[(target.get('namespace',''), target.get('name',''), reason)] += event.get('count') or 1
        for (ns, name, reason), count in related.items():
            a.add(area, 'CSI 관련 Event', 'WARN', {'reason': reason, 'count': count}, f'{ns}/{name}',
                  action='CSI 노드/컨트롤러 상태와 VolumeAttachment 이벤트 확인')
