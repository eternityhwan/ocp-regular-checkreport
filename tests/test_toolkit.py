import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from make_fixture import ROOT, build
from core import Audit, QueryError, Transport, bounded_process, redact
from healthcheck import cell, config
from nodes import analyze_logs
from certificates import fields, emit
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
            self.assertEqual(a.rows[0]['status'],'FAIL')
            self.assertNotIn('BEGIN CERTIFICATE',json.dumps(a.rows))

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
