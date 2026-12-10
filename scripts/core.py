"""Process, HTTP and fixture transport. Only collectors construct command arguments."""
import hashlib
import json
import os
import re
import selectors
import shlex
import ssl
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, HTTPSHandler, Request, build_opener

UTC = timezone.utc
DNS = re.compile(r'(?=.{1,253}$)[a-z0-9](?:[-.a-z0-9]*[a-z0-9])?$', re.I)
PEM = re.compile(r'-----BEGIN [^-\r\n]+-----.*?(?:-----END [^-\r\n]+-----|\Z)', re.S)
HEADER = re.compile(r'(?i)\b(?:authorization|proxy-authorization|cookie|set-cookie)\s*[:=].*')
SECRET = re.compile(r'''(?ix) (["']? (?:client[-_]?secret|client[-_]?key(?:-data)?|access[-_]?token|
    refresh[-_]?token|token|password|passwd|api[-_]?key|credential|\.dockerconfigjson)
    ["']?\s*[:=]\s*) (?:"[^"]*"|'[^']*'|[^\s,;&}\]]+)''')
JWT = re.compile(r'\beyJ[\w-]+\.[\w-]+\.[\w-]+\b')


def redact(value):
    if isinstance(value, dict):
        return {key: redact(item) for key, item in value.items()
                if key.lower() not in {'data', 'stringdata', 'token', 'credentials', 'managedfields',
                                       'annotations', 'client-key-data', 'password', 'authorization'}}
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    if not isinstance(value, str):
        return value
    value = PEM.sub('[PEM REDACTED]', value)
    value = HEADER.sub('[HEADER REDACTED]', value)
    value = re.sub(r'(?i)(["\'](?:authorization|cookie|set-cookie)["\']\s*:\s*)["\'][^"\']*["\']',
                   r'\1"[REDACTED]"', value)
    value = re.sub(r'(?i)(--(?:password|token|api[-_]?key)\s+)\S+', r'\1[REDACTED]', value)
    value = re.sub(r'(?i)\bsha256~[a-z0-9_-]+', '[TOKEN REDACTED]', value)
    value = SECRET.sub(r'\1[REDACTED]', value)
    value = JWT.sub('[TOKEN REDACTED]', value)
    value = re.sub(r'(?i)\b(bearer|basic)\s+[\w.+/=-]+', r'\1 [REDACTED]', value)
    value = re.sub(r'(https?://)[^/\s@]+@', r'\1[REDACTED]@', value)
    value = re.sub(r'([?&][\w.-]+=)[^\s&#]+', r'\1[REDACTED]', value)
    return re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', '', value)


def now():
    return datetime.now(UTC)


def timestamp(value):
    if not isinstance(value, str):
        return None
    value = re.sub(r'(\.\d{6})\d+', r'\1', value.replace('Z', '+00:00'))
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(UTC) if parsed.tzinfo else None
    except ValueError:
        return None


def named(item):
    meta = item.get('metadata', {})
    return '/'.join(filter(None, (meta.get('namespace'), meta.get('name'))))


UNKNOWN_ACTIONS = {
    'RBAC 권한 부족': 'oc auth can-i로 대상 리소스와 Namespace의 읽기 권한을 확인합니다.',
    'API 미지원': 'oc api-resources로 API 제공 여부 및 관련 Operator 설치 상태를 확인합니다.',
    'SSH 인벤토리 미설정': '승인된 노드의 SSH 인벤토리와 known_hosts를 설정합니다.',
    '메트릭 미수집': 'Prometheus Targets, scrape 상태와 PromQL 라벨을 확인합니다.',
    '조회 Timeout': 'API/SSH/모니터링 응답 지연과 연결을 확인한 후 재실행합니다.',
    '파싱 실패': 'technical.html에서 수집 응답과 스키마 및 클라이언트 버전을 대조합니다.',
    '추가 근거 필요': 'technical.html의 근거와 대상 상태를 확인해 미확인 범위를 좁힙니다.',
}


def unknown_reason(check, evidence):
    text = f'{check} {evidence}'.lower()
    for category, signals in (
        ('RBAC 권한 부족', ('권한 부족', '접근 권한 no', 'http 403', 'forbidden')),
        ('API 미지원', ('api 미지원', '발견된 api 없음')),
        ('SSH 인벤토리 미설정', ('ssh 미승인', 'ssh 인벤토리에 노드 없음')),
        ('조회 Timeout', ('시간 초과', 'timed out', 'timeout')),
        ('파싱 실패', ('파싱', '스키마', 'json 해석', '응답 구조', '매핑')),
        ('메트릭 미수집', ('시계열 없음', '미확인 노드 메트릭', '모니터링 route 접근 불가', 'kubelet scrape')),
    ):
        if any(signal in text for signal in signals):
            return category
    return '추가 근거 필요'


class QueryError(Exception):
    pass


def bounded_process(args, content, timeout, limit=24 * 1024 * 1024):
    deadline = time.monotonic() + timeout
    streams = [bytearray(), bytearray()]
    with subprocess.Popen(args, stdin=subprocess.PIPE if content else subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env={**os.environ, 'LC_ALL': 'C'}) as proc:
        try:
            if content:
                proc.stdin.write(content.encode())
                proc.stdin.close()
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ, streams[0])
                selector.register(proc.stderr, selectors.EVENT_READ, streams[1])
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(args[0], timeout)
                    ready = selector.select(remaining)
                    for key, _ in ready:
                        chunk = os.read(key.fd, 65536)
                        if chunk:
                            key.data.extend(chunk)
                            if len(streams[0]) + len(streams[1]) > limit:
                                raise QueryError('응답 크기 한도 초과')
                        else:
                            selector.unregister(key.fileobj)
            code = proc.wait(timeout=max(0, deadline - time.monotonic()))
            return code, *(buffer.decode(errors='replace') for buffer in streams)
        finally:
            if proc.poll() is None:
                proc.kill()


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Transport:
    def __init__(self, policy, fixture=None):
        self.policy = policy
        self.fixture = fixture
        self.calls = 0
        self.seconds = 0
        self.errors = 0
        self.route_hosts = set()
        self.token = None
        self.last_call = 0
        self.commands = []

    def limit(self):
        if self.calls >= self.policy['max_requests']:
            raise QueryError('요청 한도 초과')
        self.calls += 1
        if self.fixture is None:
            time.sleep(max(0, self.policy['request_interval_seconds'] - (time.monotonic() - self.last_call)))
            self.last_call = time.monotonic()

    def run(self, *args, content=None):
        self.limit()
        started = time.monotonic()
        self.commands.append('SSH 읽기 전용 조회 · ' + redact(args[-1]) if args[0] == 'ssh' else
                             'oc whoami -t [출력 미저장]' if args == ('oc', 'whoami', '-t') else
                             redact(shlex.join(args)))
        try:
            if self.fixture is not None:
                key = ' '.join(args)
                result = self.fixture.get('commands', {}).get(key)
                if isinstance(result, dict) and '$error' in result:
                    raise QueryError(result['$error'])
                if result is None:
                    raise QueryError('fixture 응답 없음')
                return result if isinstance(result, str) else json.dumps(result)
            code, output, stderr = bounded_process(args, content, self.policy['timeout_seconds'])
            if code:
                error = stderr.lower()
                reason = ('권한 부족' if 'forbidden' in error or 'permission denied' in error else
                          '인증 실패' if 'unauthorized' in error else
                          'API 미지원' if "the server doesn't have a resource type" in error else
                          '명령 시간 초과' if 'timed out' in error else
                          '리소스 없음' if 'notfound' in error or 'not found' in error else
                          f'종료 코드 {code}')
                raise QueryError(reason)
            return output
        except subprocess.TimeoutExpired:
            self.errors += 1
            raise QueryError('명령 시간 초과') from None
        except OSError:
            self.errors += 1
            raise QueryError('실행 파일 또는 접근 경로 없음') from None
        except QueryError:
            self.errors += 1
            raise
        finally:
            self.seconds += time.monotonic() - started

    def oc(self, *args):
        return self.run('oc', *args)

    def document(self, *args):
        try:
            result = json.loads(self.oc(*args))
        except ValueError:
            raise QueryError('JSON 해석 실패') from None
        if not isinstance(result, dict):
            raise QueryError('JSON 응답 구조 불일치')
        return result

    def get(self, resource, name=None, namespace=None, filtered=False):
        args = ['get', resource]
        if name:
            args.append(name)
        if namespace:
            args.extend(('-n', namespace))
        elif not name and resource in NAMESPACED:
            args.append('-A')
        if filtered:
            args.extend(('-o', 'jsonpath={.data.tls\.crt}'))
            return self.oc(*args)
        return self.document(*args, '-o', 'json')

    def route(self, name, namespace):
        route = self.get('routes.route.openshift.io', name, namespace)
        ingress = route.get('status', {}).get('ingress', [])
        hosts = [item.get('host', '') for item in ingress if any(c.get('type') == 'Admitted' and
                 c.get('status') == 'True' for c in item.get('conditions', []))]
        if not hosts or not DNS.fullmatch(hosts[0]) or not route.get('spec', {}).get('tls'):
            raise QueryError('승인된 TLS Route 없음')
        self.route_hosts.add(hosts[0])
        return 'https://' + hosts[0]

    def http(self, route, path, params=None):
        self.limit()
        started = time.monotonic()
        self.commands.append(redact('GET ' + route + path + (' ' + str((params or {}).get('query')) if params else '')))
        try:
            if urlsplit(route).hostname not in self.route_hosts or not route.startswith('https://'):
                raise QueryError('검증된 모니터링 Route 없음')
            if self.fixture is not None:
                value = self.fixture.get('http', {}).get(path, {}).get((params or {}).get('query', ''), None)
                if value is None:
                    raise QueryError('fixture 응답 없음')
                return value
            if not self.token:
                self.token = self.oc('whoami', '-t').strip()
                if not self.token or any(ch.isspace() for ch in self.token):
                    raise QueryError('모니터링 인증 토큰 조회 불가')
            ctx = ssl.create_default_context(cafile=self.policy['monitoring_ca_file'] or None)
            opener = build_opener(ProxyHandler({}), HTTPSHandler(context=ctx), NoRedirect())
            url = route + path + ('?' + urlencode(params) if params else '')
            request = Request(url, headers={'Authorization': 'Bearer ' + self.token})
            with opener.open(request, timeout=self.policy['timeout_seconds']) as response:
                body = response.read(4 * 1024 * 1024 + 1)
            if len(body) > 4 * 1024 * 1024:
                raise QueryError('응답 크기 한도 초과')
            return json.loads(body)
        except HTTPError as exc:
            self.errors += 1
            raise QueryError(f'HTTP {exc.code}') from None
        except (TimeoutError, URLError) as exc:
            self.errors += 1
            reason = getattr(exc, 'reason', exc)
            raise QueryError('조회 시간 초과' if isinstance(reason, TimeoutError) else 'TLS 또는 연결 실패') from None
        except ValueError:
            self.errors += 1
            raise QueryError('JSON 해석 실패') from None
        except OSError:
            self.errors += 1
            raise QueryError('TLS, 연결 또는 응답 해석 실패') from None
        finally:
            self.seconds += time.monotonic() - started


NAMESPACED = {'events', 'pods', 'deployments.apps', 'statefulsets.apps', 'daemonsets.apps',
              'persistentvolumeclaims', 'clusterserviceversions.operators.coreos.com',
              'subscriptions.operators.coreos.com', 'installplans.operators.coreos.com',
              'ingresscontrollers.operator.openshift.io', 'network.operator.openshift.io',
              'lokistacks.loki.grafana.com', 'clusterlogforwarders.observability.openshift.io',
              'clusterlogforwarders.logging.openshift.io', 'ipaddresspools.metallb.io', 'bgppeers.metallb.io',
              'argocds.argoproj.io', 'prometheuses.monitoring.coreos.com', 'alertmanagers.monitoring.coreos.com',
              'dnses.operator.openshift.io', 'configmaps'}


class Audit:
    def __init__(self, transport, policy, moment):
        self.transport = transport
        self.policy = policy
        self.moment = moment
        self.rows = []
        self.raw = {}
        self.cache = {}
        self.nodes = []
        self.resources = None
        self.route = None
        self.cluster = 'unidentified'
        self.history = []
        self.pvc = []
        self.restarts = {}
        self.progress = lambda *args: None

    def add(self, area, check, status, evidence, target='', cause='', impact='', action='', commands=(), kind='check'):
        self.rows.append(redact(dict(kind=kind, unknown_reason=unknown_reason(check, evidence) if status == 'UNKNOWN' else '',
                                     area=area, check=check, status=status, evidence=evidence,
                                     target=target, cause=cause, impact=impact, action=action, commands=commands)))

    def read(self, area, name, query, store=True):
        try:
            result = query()
            if store:
                self.raw[f'{area}/{name}'] = redact(result)
            return result
        except QueryError as exc:
            self.add(area, name, 'UNKNOWN', str(exc))
            return None

    def get(self, area, resource, name=None, namespace=None):
        key = (resource, name, namespace)
        if key not in self.cache:
            data = self.read(area, '/'.join(filter(None, key)),
                             lambda: self.transport.get(resource, name, namespace), store=False)
            self.cache[key] = data
        return self.cache[key]

    def query(self, area, name, promql):
        if not self.route:
            self.add(area, name, 'UNKNOWN', '모니터링 Route 접근 불가')
            return None
        result = self.read(area, name, lambda: self.transport.http(self.route, '/api/v1/query', {'query': promql}),
                           store=False)
        if not isinstance(result, dict) or result.get('status') != 'success':
            if result is not None:
                self.add(area, name, 'UNKNOWN', 'PromQL 응답 실패')
            return None
        values = result.get('data', {}).get('result', [])
        if not values:
            self.add(area, name, 'UNKNOWN', '시계열 없음')
            return None
        self.raw[f'{area}/{name}'] = redact(values)
        return values

    def identity(self, identifier):
        self.cluster = hashlib.sha256(identifier.encode()).hexdigest()[:16]
