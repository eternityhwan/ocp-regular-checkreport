"""Correlate event series with resource identity and current Pod observations."""
import re
import shlex
from datetime import timedelta

from core import redact, timestamp

STORAGE_REASONS = {'FailedMount', 'FailedAttachVolume', 'ProvisioningFailed', 'VolumeResizeFailed'}
NFS = re.compile(r'(?<![\w:/])((?:[\w.-]+|\[[\da-fA-F:]+\]):/[^\s\'";,()]+)')


def event_incidents(a, area):
    if getattr(a, 'events_processed', False):
        return
    a.events_processed = True
    response = a.get(area, 'events')
    if response is None:
        return
    events = response.get('items', [])
    a.raw['events/warnings'] = [event for event in events if event.get('type') == 'Warning'
                                or event.get('reason') in STORAGE_REASONS]
    if not a.raw['events/warnings']:
        a.add(area, 'Warning Events', 'PASS', '조회 범위 내 Warning Event 없음')
        return
    a.raw['events/warnings'] = redact(a.raw['events/warnings'])
    pods = a.get(area, 'pods') if any(
        (event.get('regarding') or event.get('involvedObject', {})).get('kind') == 'Pod'
        for event in a.raw['events/warnings']) else None
    from cluster import pod_ready
    by_name = {(p['metadata'].get('namespace'), p['metadata'].get('name')): p
               for p in (pods or {}).get('items', [])}
    latest = {}
    for event in a.raw['events/warnings']:
        ref = event.get('regarding') or event.get('involvedObject', {})
        ns = ref.get('namespace') or event.get('metadata', {}).get('namespace', '')
        name, uid, kind = (ref.get(k, '') for k in ('name', 'uid', 'kind'))
        reason = event.get('reason') or 'Warning'
        message = event.get('note') or event.get('message') or ''
        series = event.get('series') or {}
        first = timestamp(event.get('deprecatedFirstTimestamp') or event.get('firstTimestamp') or event.get('eventTime')
                          or event.get('metadata', {}).get('creationTimestamp'))
        last = timestamp(series.get('lastObservedTime') or event.get('deprecatedLastTimestamp')
                         or event.get('lastTimestamp') or event.get('eventTime')) or first
        count = series.get('count') or event.get('deprecatedCount') or event.get('count') or 1
        key = event.get('metadata', {}).get('uid') or (ns, event.get('metadata', {}).get('name'))
        if key == (ns, None):
            key = (ns, kind, uid or name, reason, message, first)
        record = (ns, name, uid, kind, reason, message, first, last, count)
        previous = latest.get(key)
        if previous:
            earliest = min((value for value in (previous[6], first) if value), default=None)
            newer = max((previous, record), key=lambda item: (item[7] or a.moment, item[8]))
            record = (*newer[:6], earliest, newer[7], max(previous[8], count))
        latest[key] = record
    groups = {}
    for ns, name, uid, kind, reason, message, first, last, count in latest.values():
        nfs = NFS.search(message) if reason == 'FailedMount' and re.search(r'\bnfs(?:4)?\b', message, re.I) else None
        endpoint = nfs[1] if nfs else ''
        key = (reason, endpoint) if endpoint else (reason, ns, kind, uid or name, message)
        group = groups.setdefault(key, dict(count=0, first=None, last=None, message='', affected=set(), states=set(),
                                            commands=set(), current_targets=set()))
        group['count'] += count
        if first and (not group['first'] or first < group['first']):
            group['first'] = first
        if not group['last'] or (last and last >= group['last']):
            group.update(last=last, message=message)
        pod = by_name.get((ns, name)) if kind == 'Pod' else None
        replaced = pod and uid and pod['metadata'].get('uid') != uid
        owner = next((o for o in pod['metadata'].get('ownerReferences', []) if o.get('controller')), {}) if pod and not replaced else {}
        group['affected'].add(f"{ns}/{owner.get('kind', kind or 'Object')}/{owner.get('name', name)}")
        current = '미확인'
        if kind == 'Pod' and pods is not None:
            if not pod or replaced or pod_ready(pod) in ('PASS', 'N/A') or pod.get('status', {}).get('phase') == 'Succeeded':
                current = '과거'
            elif last and a.moment - timedelta(minutes=a.policy['log_recent_minutes']) <= last <= a.moment:
                current = '지속 의심'
        if current == '미확인' and last and last < a.moment - timedelta(hours=a.policy['log_hours']):
            current = '과거 (최근 재발 기록 없음)'
        group['states'].add(current)
        if current == '지속 의심':
            group['current_targets'].add(f'{ns}/{name}')
        if ns and name and kind == 'Pod':
            group['commands'].add(f'oc -n {shlex.quote(ns)} describe pod {shlex.quote(name)}')
    for key, group in groups.items():
        reason = key[0]
        endpoint = key[1] if len(key) == 2 else ''
        states = group['states']
        ongoing = '지속 의심' if '지속 의심' in states else '미확인' if '미확인' in states else '과거'
        actionable = reason in STORAGE_REASONS or reason in {'FailedScheduling', 'FailedCreatePodSandBox', 'FailedPull', 'BackOff'}
        status = ('WARN' if ongoing == '지속 의심' and actionable else
                  'UNKNOWN' if ongoing == '미확인' and actionable else 'N/A')
        cause = ('NFS 서버 연결, Export 접근 권한 또는 Export 경로 문제 후보' if endpoint else
                 '볼륨 연결, 프로비저닝 또는 CSI 노드 문제 후보' if reason in STORAGE_REASONS else
                 '이벤트 Reason과 대상 리소스 상태를 대조해 원인 확인')
        if endpoint and re.search(r'access denied|permission denied', group['message'], re.I):
            cause = 'Export의 허용 노드, 경로 또는 NFS 인증 설정 불일치 후보'
        elif endpoint and re.search(r'timed out|no route|refused', group['message'], re.I):
            cause = '영향 노드에서 NFS 서버로의 경로, 방화벽 또는 NFS 서비스 응답 문제 후보'
        action = ('영향 노드에서 서버 연결 및 NFS 프로토콜 포트를 확인하고, 서버의 Export 경로와 노드 접근 허용 범위를 대조합니다.'
                  if endpoint else '대상 상태와 최근 이벤트를 확인하고 현재 재발이 확인되면 관련 컨트롤러 로그를 대조합니다.')
        evidence = {k: group[k] for k in ('count', 'message')}
        evidence.update(first=group['first'].isoformat() if group['first'] else None,
                        last=group['last'].isoformat() if group['last'] else None, affected=sorted(group['affected']),
                        ongoing=ongoing, basis='대상 UID, 현재 Pod Ready/종료 상태, 이벤트 최신성 대조',
                        current_targets=sorted(group['current_targets']))
        a.add(area, ('NFS FailedMount' if endpoint else reason), status, evidence, endpoint,
              cause=cause, action=action, commands=sorted(group['commands']) or ['oc get events -A'],
              kind='event')
