import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from make_fixture import ROOT, build
from core import Audit, QueryError, Transport, bounded_process, redact, unknown_reason
from healthcheck import cell, config
from nodes import analyze_logs
from certificates import fields, emit, documented_policy
from presentation import width
from unittest.mock import patch
from workloads import forecast


class ToolkitTests(unittest.TestCase):
    def setUp(self):
        self.policy = config(ROOT/'vars/policy.json')
        self.moment = datetime(2030,1,2,12,tzinfo=timezone.utc)

    def test_redaction_and_csv(self):
        text = 'Authorization: Bearer sample-secret\npassword="my secret" token=sha256~fakeunsafe'
        out = redact(text)
        for needle in ('sample-secret','my secret','fakeunsafe'):
            self.assertNotIn(needle,out)
        self.assertNotIn('private', redact({'data':{'tls.key':'private'}}))
        self.assertEqual(cell(' =cmd'), "' =cmd")

    def test_historical_and_current_logs(self):
        a = Audit(None,self.policy,self.moment)
        output = '\n'.join(['2030-01-02T02:00:00.000000000Z failed to pull image example',
                            '2030-01-02T11:55:00Z initialized error subsystem'] +
                           ['2030-01-02T11:59:00Z PLEG is not healthy password=fixture-secret'] * 3)
        analyze_logs(a,'node_logs','fixture-control','kubelet',output,'active','fixture')
        self.assertEqual([row['status'] for row in a.rows],['PASS','WARN'])
        self.assertEqual(a.rows[1]['evidence']['recent_count'],3)
        self.assertNotIn('fixture-secret', json.dumps(a.raw))
        a.rows.clear()
        analyze_logs(a,'node_logs','fixture-control','kubelet',output,'failed','fixture')
        self.assertEqual(a.rows[1]['status'],'FAIL')

    def test_unknown_and_request_limit(self):
        policy = {**self.policy,'max_requests':1}
        transport = Transport(policy, {'commands':{'oc get nodes -o json':{'$error':'권한 부족'}}})
        a = Audit(transport,policy,self.moment)
        self.assertIsNone(a.get('node_os','nodes'))
        self.assertEqual(a.rows[0]['status'],'UNKNOWN')
        with self.assertRaises(QueryError):
            transport.oc('get','pods')

    def test_unknown_categories(self):
        for message, category in [
            ('HTTP 403', 'RBAC 권한 부족'), ('발견된 API 없음', 'API 미지원'),
            ('SSH 미승인', 'SSH 인벤토리 미설정'), ('시계열 없음', '메트릭 미수집'),
            ('명령 시간 초과', '조회 Timeout'), ('JSON 해석 실패', '파싱 실패'),
        ]:
            with self.subTest(message=message):
                self.assertEqual(unknown_reason('fixture', message), category)

    def test_bounded_process(self):
        output = bounded_process((sys.executable,'-c','print("hello")'),None,2,2048)
        self.assertEqual(output,(0,'hello\n',''))
        with self.assertRaises(QueryError):
            bounded_process((sys.executable,'-c','print("x"*4096)'),None,2,1024)
        with self.assertRaises(subprocess.TimeoutExpired):
            bounded_process((sys.executable,'-c','import time; time.sleep(3)'),None,0.1)

    def test_forecast_needs_history(self):
        a = Audit(None,self.policy,self.moment)
        self.assertEqual(forecast(a,'a',100,50)['estimate'],'UNKNOWN')
        a.history = [{'started_at':(self.moment-timedelta(days=days)).isoformat(),
                      'pvc':[{'uid':'a','capacity':100,'used':used}]} for days,used in [(4,30),(2,40)]]
        self.assertEqual(forecast(a,'a',100,50)['days_to_full'],10)
        self.assertEqual(forecast(a,'b',100,50)['estimate'],'UNKNOWN')

    def test_multichain_public_only(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            cert = path/'fixture.crt'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2',
                            '-subj','/CN=fixture.example.invalid','-keyout',str(path/'temp.key'),'-out',str(cert)],
                           check=True,capture_output=True)
            pem = cert.read_text()
            parsed = fields(Audit(None,self.policy,self.moment), pem)
            a = Audit(None,self.policy,parsed['notBefore']+timedelta(hours=1))
            emit(a,'Fixture','fixture/chain',pem+pem,'fixture only')
            self.assertEqual(len(a.rows),2)
            self.assertEqual(a.rows[0]['status'],'UNKNOWN')
            self.assertNotIn('BEGIN CERTIFICATE',json.dumps(a.rows))

    def test_certificate_lifecycle_fixtures(self):
        pem = '-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----'
        policy = {'rotation_fraction': 0.8, 'rotation': 'fixture automatic'}
        for name, source, hours, age, renewal, expected in [
            ('OVN active short', 'current', 24, 4, policy, 'PASS'),
            ('OVN near expiry', 'current', 24, 23, policy, 'WARN'),
            ('OVN active expired', 'current', 24, 25, policy, 'FAIL'),
            ('OVN unknown policy', 'current', 24, 4, '미확인', 'UNKNOWN'),
            ('OVN expired CSR', 'csr', 24, 25, '미확인', 'N/A'),
            ('Service CA current trust', 'bundle', 24*780, 24*300, {}, 'PASS'),
            ('Service CA old trust', 'bundle', 24*780, 24*800, {}, 'N/A'),
            ('Kubelet valid', 'current', 24*365, 24*120, policy, 'PASS'),
            ('Kubelet expired', 'current', 24*365, 24*366, policy, 'FAIL'),
        ]:
            with self.subTest(name=name):
                audit = Audit(None, self.policy, self.moment)
                begin = self.moment - timedelta(hours=age)
                fields_fixture = {'subject': 'CN=fixture', 'serial': 'AB',
                                  'notBefore': begin, 'notAfter': begin + timedelta(hours=hours)}
                with patch('certificates.fields', return_value=fields_fixture):
                    emit(audit, name, 'fixture', pem, renewal, source)
                self.assertEqual(audit.rows[0]['status'], expected)
                self.assertEqual(audit.rows[0]['evidence']['short_lived'], hours == 24)

    def test_expired_ovn_csr_playbook_input(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            pem_file = path/'ovn.crt'
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                            '-subj', '/CN=system:ovn-node:fixture-control', '-keyout', str(path/'ovn.key'),
                            '-out', str(pem_file)], check=True, capture_output=True)
            cert = fields(Audit(None, self.policy, self.moment), pem_file.read_text())
            fixture = build()
            fixture['now'] = (cert['notAfter'] + timedelta(hours=1)).isoformat()
            fixture['commands']['oc get certificatesigningrequests.certificates.k8s.io -o json'] = {'items': [
                {'metadata': {'name': 'ovn-expired-fixture'}, 'spec': {'expirationSeconds': 86400,
                                                                     'signerName': 'kubernetes.io/kube-apiserver-client'},
                 'status': {'conditions': [{'type': 'Approved', 'status': 'True'}],
                            'certificate': base64.b64encode(pem_file.read_bytes()).decode()}}
            ]}
            fixture_path = path/'fixture.json'
            fixture_path.write_text(json.dumps(fixture))
            cfg = path/'policy.json'
            cfg.write_text(json.dumps({'timezone': 'UTC'}))
            run = subprocess.run([sys.executable, str(ROOT/'scripts/healthcheck.py'), '--fixture', str(fixture_path),
                                  '--config', str(cfg), '--areas', 'certificates', '--output', directory,
                                  '--color', 'always'], check=True, capture_output=True, text=True,
                                 env={k: v for k, v in os.environ.items() if k != 'NO_COLOR'})
            folder = Path(run.stdout.splitlines()[0].removeprefix('Reports: '))
            report = json.loads((folder/'report.json').read_text())
            self.assertIn(' UTC', run.stdout)
            self.assertIn('\033[32m', run.stdout)
            history = next(row for row in report['checks'] if row['check'] == 'CSR 발급 인증서')
            self.assertEqual(history['status'], 'N/A')
            self.assertEqual(history['evidence']['lifetime_hours'], 24)
            self.assertLess(history['evidence']['remaining_days'], 0)
            current = next(row for row in report['checks'] if row['check'] == 'OVN 노드 클라이언트 현재 인증서')
            self.assertEqual(current['status'], 'UNKNOWN')
            self.assertNotIn('FAIL', report['summary'])

    def test_serial_evidence_after_expected_rotation(self):
        a = Audit(None, self.policy, self.moment)
        a.version = '4.22.9'
        begin = self.moment - timedelta(days=330)
        evidence = {'subject': 'CN=fixture', 'serial': 'AB', 'notBefore': begin,
                    'notAfter': begin + timedelta(days=365)}
        a.history = [{'started_at': (self.moment-timedelta(days=20)).isoformat(),
                      'checks': [{'area': 'certificates', 'check': 'Kubelet Client',
                                  'target': 'fixture #1', 'evidence': evidence}]}]
        with patch('certificates.fields', return_value=evidence):
            emit(a, 'Kubelet Client', 'fixture', '-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----',
                 documented_policy(a, 'Kubelet Client'))
        self.assertEqual(a.rows[0]['status'], 'WARN')
        self.assertEqual(a.rows[0]['evidence']['rotation'], '지연 의심')

    def test_end_to_end_twice(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            fault = path/'fault.json'
            (path/'normal.json').write_text(json.dumps(build(False)))
            fault.write_text(json.dumps(build(True)))
            command=[sys.executable,str(ROOT/'scripts/healthcheck.py'),'--output',directory,'--fixture']
            normal=subprocess.run(command+[str(path/'normal.json')],check=True,capture_output=True,text=True)
            abnormal=subprocess.run(command+[str(fault)],check=True,capture_output=True,text=True)
            first=Path(normal.stdout.splitlines()[0].removeprefix('Reports: '))
            second=Path(abnormal.stdout.splitlines()[0].removeprefix('Reports: '))
            report=json.loads((second/'report.json').read_text())
            self.assertTrue(report['comparison']['previous'])
            self.assertTrue(report['summary']['FAIL'])
            self.assertNotIn('FAIL', json.loads((first/'report.json').read_text())['summary'])
            self.assertIn('21:00:00 KST', normal.stdout)
            self.assertIn('[진행] node_os · 노드 fixture-control', normal.stderr)
            self.assertIn('영역 10/10 완료', normal.stderr)
            summary = (second/'summary.txt').read_text()
            self.assertTrue(all(width(line) <= 112 for line in summary.splitlines()))
            self.assertEqual(sum(line[:2].isdigit() for line in summary.splitlines()), 9)
            self.assertNotIn('fixture-never-publish', normal.stdout)
            self.assertTrue(any(row['unknown_reason'] == 'RBAC 권한 부족' for row in report['checks']))
            groups = [row for row in report['checks'] if row['check'] == 'NFS FailedMount']
            self.assertEqual(len(groups), 2)
            active = next(row for row in groups if row['status'] == 'WARN')
            self.assertEqual(active['evidence']['count'], 7)
            self.assertEqual(len(active['evidence']['affected']), 2)
            self.assertEqual(active['evidence']['first'], '2030-01-02T11:50:00+00:00')
            past = next(row for row in groups if row['status'] == 'N/A')
            self.assertEqual(past['evidence']['ongoing'], '과거')
            self.assertEqual(len(json.loads((first/'report.json').read_text())['pvc']),1)
            self.assertTrue(any(row['status']=='UNKNOWN' and '권한 부족' in str(row['evidence']) for row in report['checks']))
            self.assertTrue(any('app +1' in str(row['evidence']) for row in report['checks']))
            self.assertNotIn('completed-fixture-job', json.dumps(report))
            for artifact in ['customer.html','technical.html','report.csv','report.json','summary.txt','raw/observations.masked.json']:
                text=(second/artifact).read_text(encoding='utf-8')
                self.assertNotIn('fixture-never-publish',text,artifact)
                self.assertNotIn('<script>',text if artifact.endswith('.html') else '')
            self.assertIn('&lt;script&gt;', (second/'technical.html').read_text())
            self.assertEqual((second/'report.json').stat().st_mode & 0o077,0)


if __name__ == '__main__':
    unittest.main()
