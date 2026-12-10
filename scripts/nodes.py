"""Node telemetry from API/Prometheus and opt-in read-only SSH."""
import json
import math
import re
from datetime import timedelta
from pathlib import Path

from cluster import condition_value, linux
from core import DNS, QueryError, named, redact, timestamp

ROOT = Path(__file__).resolve().parents[1]
LOG_RULES = [(kind, re.compile(pattern, re.I), cause, impact, action)
             for kind, pattern, cause, impact, action in json.loads((ROOT/'rules/logs.json').read_text())]
ISO_PREFIX = re.compile(r'^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))')
SSH_OS = """export LC_ALL=C
for key in meminfo loadavg uptime; do printf '\n[%s]\n' "$key"; cat "/proc/$key"; done
printf '\n[cpu]\n'
head -n1 /proc/stat
sleep 1
head -n1 /proc/stat
printf '\n[filesystem]\n'
df -P -B1 /
printf '\n[inodes]\n'
df -Pi /
printf '\n[network]\n'
ip -o link
ip -br address
ip route show table all
ip -6 route show table all
printf '\n[bond]\n'
for file in /proc/net/bonding/*; do if test -r "$file"; then cat "$file"; fi; done
printf '\n[ntp]\n'
if command -v chronyc >/dev/null; then chronyc -n tracking; else timedatectl show -p NTPSynchronized; fi
printf '\n[services]\n'
for unit in kubelet crio; do printf '%s ' "$unit"; systemctl is-active "$unit"; done
true
"""
OS_METRICS = {
    'CPU (%)': ('100 * (1 - avg by(instance) (rate(node_cpu_seconds_total{mode="idle"}[5m])))', 'cpu_warn_percent'),
    'Memory (%)': ('100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)', 'memory_warn_percent'),
    'Memory Available (bytes)': ('node_memory_MemAvailable_bytes', None),
    'Swap used (bytes)': ('node_memory_SwapTotal_bytes - node_memory_SwapFree_bytes', None),
    'Load Average': ('node_load1', None),
    'Uptime (s)': ('time() - node_boot_time_seconds', None),
    'Root filesystem (%)': ('100 * (1 - node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"})',
                            'filesystem_warn_percent'),
    'Root inode (%)': ('100 * (1 - node_filesystem_files_free{mountpoint="/"} / node_filesystem_files{mountpoint="/"})',
                       'inode_warn_percent'),
    'NIC link': ('node_network_carrier', None),
    'NIC MTU': ('node_network_mtu_bytes', None),
    'NTP sync': ('node_timex_sync_status', None),
    'OOM count': ('increase(node_vmstat_oom_kill[LOG_HOURS])', None),
    'Kubelet scrape': ('up{job="kubelet",metrics_path="/metrics"}', None),
}


def metric_value(row):
    try:
        value = float(row['value'][1])
        return value if math.isfinite(value) else None
    except (KeyError, ValueError, IndexError, TypeError):
        return None


def ssh(a, node, command):
    entry = a.ssh_inventory.get(node)
    if not isinstance(entry, dict):
        raise QueryError('승인된 SSH 인벤토리에 노드 없음')
    host, user = entry.get('host', ''), entry.get('user', '')
    if not DNS.fullmatch(host) or not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', user):
        raise QueryError('SSH 인벤토리 형식 오류')
    args = ['ssh', '-F', '/dev/null', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
            '-o', 'ConnectTimeout=5', '-o', 'ClearAllForwardings=yes']
    if entry.get('known_hosts'):
        args.extend(('-o', 'UserKnownHostsFile=' + entry['known_hosts']))
    if entry.get('identity_file'):
        args.extend(('-o', 'IdentitiesOnly=yes', '-i', entry['identity_file']))
    return a.transport.run(*args, f'{user}@{host}', command)


def map_node(a, labels):
    if labels.get('node') in {named(item) for item in a.nodes}:
        return labels['node']
    instance = labels.get('instance', '')
    host = instance[1:].split(']')[0] if instance.startswith('[') else instance.split(':')[0]
    matches = [named(n) for n in a.nodes if host and host in
               {named(n), *(addr.get('address') for addr in n.get('status', {}).get('addresses', []))}]
    return matches[0] if len(matches) == 1 else None


def ssh_os(a, node, text, available):
    area = 'node_os'
    sections = {}
    for match in re.finditer(r'^\[(\w+)\]\n(.*?)(?=^\[\w+\]\n|\Z)', text, re.M | re.S):
        sections[match[1]] = match[2].strip()
    parsed = {}
    mem = {k: int(v) * 1024 for k, v in re.findall(r'^([\w()]+):\s+(\d+) kB', sections.get('meminfo', ''), re.M)}
    if mem.get('MemTotal') and 'MemAvailable' in mem:
        parsed.update({'Memory (%)': 100 * (1 - mem['MemAvailable']/mem['MemTotal']),
                       'Memory Available (bytes)': mem['MemAvailable']})
    if {'SwapTotal', 'SwapFree'} <= mem.keys():
        parsed['Swap used (bytes)'] = mem['SwapTotal'] - mem['SwapFree']
    cpu = re.findall(r'^cpu\s+((?:\d+\s+){7}\d+)', sections.get('cpu', ''), re.M)
    if len(cpu) == 2:
        delta = [int(b) - int(a) for a, b in zip(cpu[0].split(), cpu[1].split())]
        if sum(delta) > 0 and min(delta) >= 0:
            parsed['CPU (%)'] = 100 * (1 - (delta[3]+delta[4])/sum(delta))
    for key, label in [('filesystem', 'Root filesystem (%)'), ('inodes', 'Root inode (%)')]:
        percentage = re.search(r'\b(\d+)%\s+/\s*$', sections.get(key, ''))
        if percentage:
            parsed[label] = float(percentage[1])
    for key, label in [('loadavg', 'Load Average'), ('uptime', 'Uptime (s)')]:
        if sections.get(key):
            parsed[label] = sections[key].split()[0]
    ntp = sections.get('ntp', '')
    ntp_state = ('WARN' if re.search(r'Not synchronised|NTPSynchronized=no|7F7F0101', ntp, re.I) else
                 'PASS' if re.search(r'Leap status\s*:\s*Normal|NTPSynchronized=yes', ntp, re.I) else 'UNKNOWN')
    if (node, 'NTP sync') not in available:
        a.add(area, 'NTP sync', ntp_state, ntp or '시간 동기화 조회 불가', node)
        if ntp_state != 'UNKNOWN':
            available.add((node, 'NTP sync'))
    for label, value in parsed.items():
        if (node, label) not in available:
            threshold = OS_METRICS[label][1]
            a.add(area, label, 'WARN' if threshold and value >= a.policy[threshold] else 'PASS', value, node)
            available.add((node, label))
    net = sections.get('network', '')
    a.add(area, 'NIC·주소·라우팅·MTU·Bond', 'PASS' if net else 'UNKNOWN',
          {'ip': net, 'bond': sections.get('bond') or 'Bond 정보 없음'}, node)
    for unit in ('kubelet', 'crio'):
        match = re.search(rf'^{unit}\s+([\w-]+)', sections.get('services', ''), re.M)
        observed = match[1] if match else 'unknown'
        a.service_states[(node, unit)] = observed
        a.add(area, unit, 'PASS' if observed == 'active' else 'FAIL' if observed in ('failed','inactive') else 'UNKNOWN',
              observed, node, action=f'해당 노드에서 systemctl status {unit} 확인')


def node_os(a):
    area = 'node_os'
    available = set()
    for label, (query, threshold) in OS_METRICS.items():
        for series in a.query(area, label, query.replace('LOG_HOURS', f'{a.policy["log_hours"]}h')) or []:
            labels = series.get('metric', {})
            node = map_node(a, labels)
            value = metric_value(series)
            if value is None or not node:
                a.add(area, label, 'UNKNOWN', {'값': value, '매핑': labels}, node or '')
                continue
            available.add((node, label))
            warn = ((threshold and value >= a.policy[threshold]) or
                    (label == 'NTP sync' and value == 0) or (label == 'OOM count' and value > 0))
            state = ('WARN' if warn else 'UNKNOWN' if label == 'Kubelet scrape' and value == 0 else 'PASS')
            a.add(area, label, state, value, node + ('/' + labels['device'] if labels.get('device') else ''))
    targets = linux(a.nodes)
    for index, item in enumerate(targets):
        node = named(item)
        a.progress(area, node, index, len(targets))
        if node in a.ssh_inventory:
            text = a.read(area, node+' OS SSH', lambda: ssh(a, node, SSH_OS), store=False)
            if text is not None:
                a.raw[f'{area}/{node}'] = redact(text)
                ssh_os(a, node, text, available)
        else:
            a.add(area, '상세 OS·서비스 상태', 'UNKNOWN', 'SSH 미승인. 상세 IP·라우팅·Bond·systemd 조회 생략', node)
        missing = [label for label in OS_METRICS if (node, label) not in available]
        if missing:
            a.add(area, '미확인 노드 메트릭', 'UNKNOWN', missing, node)


def log_time(line):
    # Some clients prefix records with the node name, even when requesting JSON.
    if not line.startswith('{') and re.match(r'^[a-zA-Z0-9.-]+\s+\{', line):
        line = line.split(None, 1)[1]
    if line.startswith('{'):
        try:
            data = json.loads(line)
            value = data.get('__REALTIME_TIMESTAMP')
            if value:
                from datetime import datetime, timezone
                return datetime.fromtimestamp(int(value) / 1000000, timezone.utc), str(data.get('MESSAGE', ''))
        except (ValueError, TypeError, AttributeError, OverflowError, OSError):
            return None, line
    match = ISO_PREFIX.match(line)
    return (timestamp(match[1]), line[match.end():].strip()) if match else (None, line)


def analyze_logs(a, area, target, service, output, service_state, source):
    key = f'{area}/{target}/{service}'
    a.raw[key] = redact(output)
    since = a.moment - timedelta(hours=a.policy['log_hours'])
    recent = a.moment - timedelta(minutes=a.policy['log_recent_minutes'])
    groups = {}
    undated = 0
    for line in output.splitlines():
        at, message = log_time(line)
        if at is None:
            undated += 1
            continue
        if at < since or at > a.moment:
            continue
        for kind, pattern, cause, impact, action in LOG_RULES:
            if not pattern.search(message):
                continue
            group = groups.setdefault(kind, dict(count=0, recent_count=0, first=at, last=at, example='',
                                                 cause=cause, impact=impact, action=action))
            group['count'] += 1
            group['recent_count'] += int(at >= recent)
            group['first'] = min(at, group['first'])
            if at >= group['last']:
                group.update(last=at, example=redact(message)[:450])
            break
    truncated = len(output.splitlines()) >= a.policy['log_lines']
    if not groups:
        a.add(area, service + ' 로그', 'UNKNOWN' if (undated and output.strip()) or truncated else 'PASS',
              {'source': source, 'undated': undated, 'hours': a.policy['log_hours'],
               'message': '수집 범위에 분류된 오류 없음', 'line_limit_reached': truncated}, target)
    for kind, group in groups.items():
        repeated = group['recent_count'] >= a.policy['log_repeat_count']
        active = service_state in ('inactive', 'failed', 'FAIL')
        timing = ('현재 상태 이상과 함께 반복' if active and repeated else '최근 반복; 지속 장애 미확인' if repeated
                  else '최근 단발/간헐' if group['recent_count'] else '과거 이력')
        level = 'FAIL' if active and repeated else 'WARN' if group['recent_count'] else 'PASS'
        evidence = {**{k: group[k] for k in ('count', 'recent_count', 'example')},
                    'first': group['first'].isoformat(), 'last': group['last'].isoformat(),
                    'timing': timing, 'service_state': service_state, 'source': source, 'undated': undated,
                    'line_limit_reached': truncated}
        commands = (f'journalctl -u {service} --since "-1 hour" --no-pager',) if service in ('kubelet', 'crio') else (
            f'oc -n {target.split("/")[0]} logs {target.split("/")[-1]} --since=1h',)
        a.add(area, service + ' · ' + kind, level, evidence, target, group['cause'], group['impact'], group['action'], commands)


def node_logs(a):
    area = 'node_logs'
    help_text = a.read(area, 'node-logs 옵션', lambda: a.transport.oc('adm', 'node-logs', '--help'), store=False) or ''
    hours = a.policy['log_hours']
    lines = a.policy['log_lines']
    targets = linux(a.nodes)
    for index, node in enumerate(targets):
        name = named(node)
        a.progress(area, name, index, len(targets))
        for service in ('kubelet', 'crio', 'kernel'):
            output = None
            source = 'oc adm node-logs'
            if '--unit' in help_text and '--tail' in help_text and service != 'kernel':
                args = [name, f'--unit={service}', f'--tail={lines}']
                if re.search(r'(?<![\w-])--since\b', help_text):
                    args.append(f'--since=-{hours}h')
                if re.search(r'(?<![\w-])--output\b', help_text):
                    args.append('--output=json')
                output = a.read(area, f'{name}/{service} node-logs',
                                lambda: a.transport.oc('adm', 'node-logs', *args), store=False)
            if output is not None and output.strip() and not any(log_time(line)[0] for line in output.splitlines()):
                a.raw[f'{area}/{name}/{service}/undated'] = redact(output)
                output = None
            if output is None and name in a.ssh_inventory:
                source = '승인된 SSH journalctl'
                selector = '-k' if service == 'kernel' else f'-u {service}'
                command = f'journalctl {selector} --since="-{hours} hours" -n {lines} -o json --no-pager'
                output = a.read(area, f'{name}/{service} SSH', lambda: ssh(a, name, command), store=False)
            if output is None:
                a.add(area, f'{service} 로그', 'UNKNOWN', '시간과 출력량을 제한하는 로그 조회 경로 미확인', name)
                continue
            state = a.service_states.get((name, service), 'UNKNOWN')
            analyze_logs(a, area, name, service, output, state, source)
