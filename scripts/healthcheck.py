#!/usr/bin/env python3
"""OpenShift read-only health check entry point."""
import argparse
import csv
import json
import os
import platform
import re
import sys
import time
import uuid
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from collections import Counter
from pathlib import Path

from certificates import certificates
from cluster import cluster, control_plane, network_operators, preflight
from core import Audit, Transport, UNKNOWN_ACTIONS, named, now, timestamp
from presentation import (LABELS, NODE_COLUMNS, SERVICE_COLUMNS, issue_fields, local_time,
                          readable, terminal, view)
from nodes import node_logs, node_os
from workloads import storage, workload

ROOT = Path(__file__).resolve().parents[1]
AREAS = {'cluster': cluster, 'node_os': node_os, 'node_logs': node_logs,
         'control_plane': control_plane, 'certificates': certificates, 'workload': workload,
         'storage': storage, 'network_operators': network_operators}
COLUMNS = ('area','check','status','target','evidence','cause','impact','action','commands')


def read_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def write_json(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + '\n', encoding='utf-8')


def history(root, cluster_id):
    if cluster_id == 'unidentified':
        return []
    results = []
    for path in sorted(root.glob('*/report.json'))[-60:]:
        try:
            data = read_json(path)
            if data.get('cluster') == cluster_id and timestamp(data.get('started_at')):
                results.append(data)
        except (OSError, ValueError, AttributeError):
            continue
    return results


def jinja():
    try:
        import jinja2
    except ModuleNotFoundError:
        import ansible  # Rocky/RHEL ansible-core exposes its vendored Jinja2 on import.
        import jinja2
    return jinja2.Environment(loader=jinja2.FileSystemLoader(ROOT/'templates'),
                              autoescape=jinja2.select_autoescape(('html',)), undefined=jinja2.StrictUndefined)


def data_text(value):
    return json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list, tuple)) else str(value)


def cell(value):
    text = data_text(value)
    return "'" + text if text.lstrip().startswith(('=', '+', '-', '@')) else text


def write_reports(folder, report, raw):
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    (folder/'raw').mkdir(mode=0o700)
    write_json(folder/'raw'/'observations.masked.json', raw)
    write_json(folder/'report.json', report)
    with (folder/'report.csv').open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows({key: cell(row[key]) for key in COLUMNS} for row in report['checks'])
    (folder/'summary.txt').write_text(terminal(report), encoding='utf-8')
    template = jinja().get_template('report.html')
    context = dict(report=report, data=view(report), labels=LABELS, node_columns=NODE_COLUMNS,
                   service_columns=SERVICE_COLUMNS, issue_fields=issue_fields, readable=readable,
                   local_time=local_time, remedies=UNKNOWN_ACTIONS)
    (folder/'customer.html').write_text(template.render(**context, detailed=False), encoding='utf-8')
    (folder/'technical.html').write_text(template.render(**context, detailed=True, raw=raw), encoding='utf-8')


def config(path):
    base = read_json(ROOT/'vars/policy.json')
    custom = read_json(path)
    if not isinstance(custom, dict) or custom.keys() - base.keys():
        raise ValueError('알 수 없는 설정 키')
    base.update(custom)
    ZoneInfo(base['timezone'])
    for key, low, high in [('timeout_seconds', 1, 120), ('log_hours', 1, 168), ('log_lines', 1, 20000),
                           ('log_recent_minutes', 1, 240), ('log_repeat_count', 1, 10000),
                           ('max_requests', 1, 5000), ('pvc_forecast_min_days', 1, 60)]:
        value = base[key]
        if type(value) is not int or not low <= value <= high:
            raise ValueError(f'설정 범위 오류 {key}')
    if base['log_recent_minutes'] > base['log_hours'] * 60:
        raise ValueError('최근 로그 시간은 전체 수집 기간 이하여야 함')
    if not 0 <= base['request_interval_seconds'] <= 2:
        raise ValueError('요청 간격 범위 오류')
    for key, value in base.items():
        if key.endswith('_warn_percent') and (type(value) not in (float,int) or not 0 < value <= 100):
            raise ValueError(f'백분율 임계치 오류 {key}')
    thresholds = [base] + list(base['certificate_overrides'].values())
    for row in thresholds:
        warn = row.get('warn_days', base['certificate_warn_days'])
        fail = row.get('fail_days', base['certificate_fail_days'])
        if not 0 <= fail <= warn:
            raise ValueError('인증서 임계치 오류')
    return base


def fingerprint(a, fresh=False):
    fields = []
    for resource, name in [('clusterversions.config.openshift.io','version'), ('nodes',None),
                           ('clusteroperators.config.openshift.io',None)]:
        response = a.read('preflight', resource + ' 상태 비교',
                          lambda: a.transport.get(resource, name), store=False) if fresh else a.get('preflight', resource, name)
        if response is None:
            fields.append(None)
            continue
        items = response.get('items', [response])
        fields.append({item.get('metadata', {}).get('name', name): {
            'generation': item.get('metadata', {}).get('generation'),
            'conditions': {row.get('type'): row.get('status') for row in item.get('status', {}).get('conditions', [])},
            'unschedulable': bool(item.get('spec', {}).get('unschedulable'))} for item in items})
    return fields


def execute(args):
    start = time.monotonic()
    policy = config(args.config)
    fixture = read_json(args.fixture) if args.fixture else None
    if fixture is not None and (not isinstance(fixture, dict) or not fixture.get('fixture')):
        raise ValueError('유효한 가상 클러스터 자료가 필요')
    transport = Transport(policy, fixture)
    fixture_time = timestamp(fixture.get('now')) if fixture else None
    a = Audit(transport, policy, fixture_time or now())
    a.ssh_inventory = read_json(args.ssh_inventory) if args.ssh_inventory and fixture is None else {}
    a.cert_inventory = read_json(args.cert_inventory) if args.cert_inventory and fixture is None else []
    a.service_states = {}
    selected = args.areas.split(',') if args.areas else list(AREAS)
    if set(selected) - {*AREAS, 'preflight'}:
        raise ValueError('지원하지 않는 점검 영역')
    total = len([area for area in AREAS if area in selected]) + 2
    completed = 0

    def progress(area, node='', done=0, node_total=0):
        target = f' · 노드 {node} ({done}/{node_total} 완료)' if node else ''
        print(f'[진행] {area}{target} · 영역 {completed}/{total} 완료 · {time.monotonic()-start:.1f}초',
              file=sys.stderr, flush=True)

    a.progress = progress
    progress('preflight')
    preflight(a)
    completed += 1
    before = fingerprint(a)
    output_root = Path(args.output).resolve() / ('fixture' if fixture is not None else 'live') / a.cluster
    a.history = history(output_root, a.cluster)
    for area, collector in AREAS.items():
        if area not in selected:
            continue
        progress(area)
        try:
            collector(a)
        except (ValueError, TypeError, KeyError, AttributeError, IndexError) as exc:
            a.add(area, '수집 데이터 구조', 'UNKNOWN', f'{type(exc).__name__}: 예상한 스키마와 일치하지 않음')
        completed += 1
    progress('상태 비교 및 보고서')
    after = fingerprint(a, fresh=True)
    complete = all(item is not None for item in before + after)
    changed = [label for label,b,c in zip(('ClusterVersion','Nodes','ClusterOperators'),before,after)
               if b is not None and c is not None and b != c]
    a.add('preflight', '점검 전후 상태', 'WARN' if changed else 'PASS' if complete else 'UNKNOWN',
          {'changed': changed, 'complete': complete, 'note': '관측된 상태 변화. 원인 귀속은 하지 않음'})
    report = {'toolkit': (ROOT/'VERSION').read_text().strip(), 'mode': 'fixture' if fixture is not None else 'live',
              'started_at': a.moment.isoformat(), 'cluster': a.cluster, 'ocp_version': getattr(a, 'version', None),
              'timezone': policy['timezone'], 'nodes': [named(node) for node in a.nodes],
              'commands': transport.commands, 'areas': selected, 'summary': dict(Counter(row['status'] for row in a.rows)),
              'checks': sorted(a.rows,key=lambda row: LABELS.index(row['status'])),
              'pvc': a.pvc, 'restarts': a.restarts,
              'measurements': {'requests': transport.calls, 'command_http_failures': transport.errors,
                               'elapsed_seconds': round(time.monotonic()-start,3), 'io_seconds': round(transport.seconds,3),
                               'bastion_python': platform.python_version(), 'concurrent_node_access': 1},
              'comparison': {'previous': a.history[-1]['started_at'] if a.history else None}}
    run_name = now().strftime('%Y%m%dT%H%M%S%fZ') + '-' + uuid.uuid4().hex[:6]
    folder = output_root / run_name
    write_reports(folder, report, a.raw)
    print(f'Reports: {folder}')
    print(terminal(report, use_color(args)), end='')
    completed += 1
    progress('완료')


def use_color(args):
    return 'NO_COLOR' not in os.environ and (args.color == 'always' or
                                             (args.color == 'auto' and sys.stdout.isatty()))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', default=ROOT/'vars/policy.json')
    parser.add_argument('--output', default=ROOT/'reports')
    parser.add_argument('--areas')
    parser.add_argument('--color', choices=('auto', 'always', 'never'), default='auto')
    parser.add_argument('--fixture')
    parser.add_argument('--ssh-inventory')
    parser.add_argument('--cert-inventory')
    parser.add_argument('--show', metavar='REPORT_JSON_OR_DIRECTORY', type=Path)
    args = parser.parse_args()
    try:
        if args.show:
            print(terminal(read_json(args.show/'report.json' if args.show.is_dir() else args.show),
                           use_color(args)), end='')
        else:
            execute(args)
    except (OSError, ValueError, KeyError, TypeError, ZoneInfoNotFoundError) as exc:
        parser.exit(2, f'Health check setup error ({type(exc).__name__}). 입력 파일 및 출력 경로를 확인하세요.\n')


if __name__ == '__main__':
    main()
