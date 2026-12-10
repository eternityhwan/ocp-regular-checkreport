"""Shared terminal and offline report presentation."""
import re
import unicodedata
from collections import Counter
from zoneinfo import ZoneInfo

from core import UNKNOWN_ACTIONS, timestamp

LABELS = ('FAIL', 'WARN', 'UNKNOWN', 'PASS', 'N/A')
COLORS = dict(zip(LABELS, ('31', '33', '35', '32', '36')))
SECTIONS = (
    ('Cluster Overview', ('preflight', 'cluster')),
    ('Node Resource Status', ('node_os',)),
    ('Node OS Services', ('node_logs',)),
    ('Control Plane', ('control_plane',)),
    ('Certificate Status', ('certificates',)),
    ('Storage Status', ('storage',)),
    ('Network and Operators', ('network_operators', 'workload')),
    ('Major Issues', ()),
    ('Check Summary', ()),
)
NODE_COLUMNS = ('Node', 'CPU', 'Memory', 'Swap', 'Root FS', 'Uptime')
SERVICE_COLUMNS = ('Node', 'NTP', 'Kubelet', 'CRI-O')
NODE_CHECKS = ('CPU (%)', 'Memory (%)', 'Swap used (bytes)', 'Root filesystem (%)', 'Uptime (s)',
               'NTP sync', 'kubelet', 'crio')


def local_time(value, zone):
    parsed = timestamp(value)
    if parsed:
        return parsed.astimezone(zone).strftime('%Y-%m-%d %H:%M:%S %Z')
    return value if isinstance(value, str) else '—'


def readable(value, zone):
    if isinstance(value, dict):
        return ' · '.join(f'{key}={readable(item, zone)}' for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return ' / '.join(readable(item, zone) for item in value) or '—'
    if value is None:
        return '—'
    if isinstance(value, str):
        return re.sub(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})',
                      lambda match: local_time(match[0], zone), value)
    return str(value)


def node_value(row, index):
    if not row:
        return 'UNKNOWN'
    state, value = row['status'], row['evidence']
    if state == 'UNKNOWN':
        return state
    if index in (0, 1, 3):
        label = f'{value:.1f}%'
    elif index == 2:
        label = f'{value / 2**20:.1f} MiB'
    elif index == 4:
        seconds = int(float(value))
        label = f'{seconds//86400}d {seconds//3600%24:02}h'
    elif index == 5:
        label = '동기화' if state == 'PASS' else '미동기화'
    else:
        label = str(value)
    return label if state == 'PASS' else f'{state} {label}'


def view(report):
    zone = ZoneInfo(report.get('timezone', 'Asia/Seoul'))
    checks = report['checks']
    nodes = sorted(set(report.get('nodes', [])) | {r['target'] for r in checks if r['check'] == 'Node Ready'})
    node_set = set(nodes)
    observed = {}
    for row in checks:
        node = row['target'].split('/', 1)[0]
        if node in node_set and row['check'] in NODE_CHECKS and row['area'] == 'node_os':
            observed.setdefault((node, row['check']), row)
    values = [[node, *(node_value(observed.get((node, key)), i) for i, key in enumerate(NODE_CHECKS))]
              for node in nodes]
    sections = []
    for title, areas in SECTIONS[:7]:
        counts = Counter(r['status'] for r in checks if r['area'] in areas and r.get('kind') != 'event')
        sections.append((title, [counts[status] for status in LABELS]))
    incidents = [r for r in checks if r.get('kind') == 'event']
    mount_targets = {target for row in incidents if row['check'] == 'NFS FailedMount' and row['status'] == 'WARN'
                     for target in row['evidence']['current_targets']}
    issues = [r for r in checks if r['status'] in ('FAIL', 'WARN')
              and not (r['check'] == 'Pod Ready' and r['target'] in mount_targets)]
    issues.sort(key=lambda row: (LABELS.index(row['status']), row.get('kind') != 'event'))
    components = [(r['target'], r['status']) for r in checks if r['check'] == 'clusteroperators.config.openshift.io']
    unknown = Counter((r.get('unknown_reason') or '추가 근거 필요') for r in checks if r['status'] == 'UNKNOWN')
    overall = next((status for status in LABELS if report['summary'].get(status)), 'N/A')
    return dict(zone=zone, overall=overall, resources=[row[:6] for row in values],
                services=[[row[0], *row[6:]] for row in values], sections=sections, issues=issues, components=components,
                history=[r for r in incidents if r['status'] not in ('FAIL', 'WARN')],
                unknown=[(reason, count, UNKNOWN_ACTIONS[reason]) for reason, count in unknown.most_common()])


def issue_fields(row, zone):
    evidence = row['evidence']
    if row.get('kind') == 'event':
        yield '영향 Namespace / Workload', ', '.join(evidence['affected'])
        yield '횟수 / 최초 / 마지막', f"{evidence['count']} / {local_time(evidence['first'], zone)} / {local_time(evidence['last'], zone)}"
        yield '현재', evidence['ongoing']
        yield '대표 메시지', evidence['message']
        yield '판단 근거', evidence['basis']
    elif isinstance(evidence, dict):
        notes = ('assessment', 'rotation', 'percent', 'state', 'reason', 'reasons', 'phase', 'message', 'available',
                 'desired', 'conditions', 'Available', 'Degraded', 'Progressing', 'recent_count', 'notAfter')
        selected = {key: evidence[key] for key in notes if key in evidence and evidence[key] is not None}
        yield '판단 근거', readable(selected, zone) if selected else '개별 점검의 상세 근거 참조'
    else:
        yield '판단 근거', readable(evidence, zone)
    for key, label in [('cause', '추정 원인'), ('action', '대응 방법')]:
        if row[key]:
            yield label, row[key]
    if row['commands']:
        yield '확인 명령', ' / '.join(row['commands'])


def width(value):
    return sum(0 if unicodedata.combining(ch) else 2 if unicodedata.east_asian_width(ch) in 'WF' else 1
               for ch in value)


def clip(value, maximum):
    value = ' '.join(str(value).split())
    if width(value) <= maximum:
        return value
    size = 0
    for i, ch in enumerate(value):
        size += width(ch)
        if size >= maximum:
            return value[:i] + '…'
    return value


def terminal(report, color=False):
    data = view(report)
    zone = data['zone']

    def style(text):
        status = text.split(' ', 1)[0] if text else ''
        return f'\033[{COLORS[status]}m{text}\033[0m' if color and status in COLORS else text

    def table(headers, rows, sizes):
        for row in ([headers] if headers else []) + list(rows):
            cells = [clip(value, size) for value, size in zip(row, sizes)]
            lines.append('  ' + '  '.join(style(cell) + ' ' * (size - width(cell))
                                          for cell, size in zip(cells, sizes)).rstrip())

    label = local_time(report['started_at'], zone)
    lines = []
    for index, (title, _) in enumerate(SECTIONS, 1):
        lines.append(f'{index:02d}. {title}')
        if index == 1:
            table(('Cluster', 'OCP', 'State', 'Checked at'),
                  [(report['cluster'], report.get('ocp_version') or 'UNKNOWN', data['overall'], label)],
                  (24, 15, 11, 33))
        if index <= 7:
            _, counts = data['sections'][index-1]
            lines.append('  ' + '  '.join(style(f'{status} {count}') for status, count in zip(LABELS, counts)))
        if index in (2, 3):
            rows, headers, sizes = ((data['resources'], NODE_COLUMNS, (40, 11, 11, 14, 11, 11)) if index == 2
                                     else (data['services'], SERVICE_COLUMNS, (40, 17, 18, 18)))
            if rows:
                table(headers, rows, sizes)
        if index == 8:
            issues = data['issues']
            if not issues:
                lines.append('  보고된 WARN/FAIL 없음')
            for position, row in enumerate(issues[:8]):
                table(None if position else ('State', 'Issue', 'Target'), [(row['status'], row['check'], row['target'])], (9, 39, 55))
                for key, value in issue_fields(row, zone):
                    lines.append('    ' + clip(f'{key} · {value}', 108))
            if len(issues) > 8:
                lines.append(f'  추가 {len(issues)-8}건 · technical.html')
            if data['history']:
                lines.append(f"  상세 이벤트 그룹 {len(data['history'])}건 · technical.html")
        if index == 9:
            counts = report['summary']
            lines.append('  ' + '  '.join(style(f'{state} {counts.get(state, 0)}') for state in LABELS))
            elapsed = report.get('measurements', {}).get('elapsed_seconds')
            if elapsed is not None:
                lines.append(f'  수집 경과 {elapsed:.1f}초')
            for reason, count, remedy in data['unknown']:
                lines.append('  ' + clip(f'{reason} ({count}) · {remedy}', 110))
        lines.append('')
    return '\n'.join(lines)
