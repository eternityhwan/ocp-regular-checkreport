"""Build synthetic OpenShift responses without a client or cluster."""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))

from cluster import NETWORK, OPTIONAL, STATIC
from nodes import OS_METRICS
from workloads import POD_TOP, PVC_CAPACITY, PVC_USED


def conditions(**values):
    return [{'type': k, 'status': v} for k,v in values.items()]


def obj(name, status=None, spec=None, ns=None, **meta):
    return {'metadata': {'name': name, 'namespace': ns, **meta}, 'status': status or {}, 'spec': spec or {}}


def series(value, **labels):
    return {'metric':labels, 'value':[1893502800,str(value)]}


def result(*rows):
    return {'status':'success','data':{'resultType':'vector','result':list(rows)}}


def build(fault=False):
    date = '2030-01-02T12:00:00+00:00'
    node = 'fixture-control'
    app = 'sample-app'
    ns = 'sample-project'
    commands = {
        'python3 --version': 'Python 3.9.25',
        'ansible-playbook --version': 'ansible-playbook [core 2.14.18]',
        'oc version --client -o json': {'clientVersion':{'gitVersion':'4.22.9-fixture'}},
        'oc version -o json': {'openshiftVersion':'4.22.9'},
        'oc config current-context': 'fixture',
        'oc whoami': 'fixture-observer',
        'oc auth can-i list nodes --all-namespaces': 'yes',
        'oc auth can-i list pods --all-namespaces': 'yes',
        'oc auth can-i get pods/log --all-namespaces': 'yes',
        'oc auth can-i get nodes/proxy --all-namespaces': 'yes',
        'oc api-resources -o name': '\n'.join(sorted({*NETWORK, *STATIC, 'nodes', 'pods',
            'clusterserviceversions.operators.coreos.com','subscriptions.operators.coreos.com',
            'installplans.operators.coreos.com'})),
        'oc get --raw=/readyz?verbose': '[+]etcd ok\nreadyz check passed',
        'oc adm node-logs --help': ' --unit string\n --tail int\n --since duration\n --output string'
    }

    def put(resource, data, name='', namespace=''):
        args = ['oc', 'get', resource]
        if name:
            args.append(name)
        if namespace:
            args.extend(('-n', namespace))
        commands[' '.join(args + ['-o','json'])] = data if isinstance(data,dict) else {'items':data}

    put('nodes', [obj(node, {'conditions': conditions(Ready='True'),
        'nodeInfo': {'osImage':'Red Hat Enterprise Linux CoreOS fixture','operatingSystem':'linux','kernelVersion':'fixture'},
        'addresses':[{'type':'InternalIP','address':'192.0.2.10'}]}, labels={'kubernetes.io/os':'linux',
            'node-role.kubernetes.io/master':'','node-role.kubernetes.io/worker':''},
            annotations={'machineconfiguration.openshift.io/currentConfig':'rendered-fixture',
                         'machineconfiguration.openshift.io/desiredConfig':'rendered-fixture',
                         'machineconfiguration.openshift.io/state':'Done'})])
    put('clusterversions.config.openshift.io', obj('version', {'conditions':conditions(Available='True',Progressing='False'),
        'desired':{'version':'4.22.9'}, 'history':[{'version':'4.22.9','state':'Completed'}]},
        {'clusterID':'synthetic-fixture-2030'}), 'version')
    put('clusteroperators.config.openshift.io', [obj('network', {'conditions':conditions(Available='True',Degraded='False')}),
        obj('ingress', {'conditions':conditions(Available='False' if fault else 'True',
            Degraded='True' if fault else 'False',Progressing='False')})])
    put('machineconfigpools.machineconfiguration.openshift.io', [obj('master',{'conditions':conditions(Updated='True',Updating='False',Degraded='False')})])
    if fault:
        commands['oc get machineconfigpools.machineconfiguration.openshift.io -o json']={'$error':'권한 부족'}

    for svc in ('thanos-querier','alertmanager-main','prometheus-k8s'):
        put('routes.route.openshift.io',obj(svc,{'ingress':[{'host':f'{svc}.fixture.example.invalid',
                    'conditions':conditions(Admitted='True')}]},{'tls':{'termination':'reencrypt'}}),svc,'openshift-monitoring')
    ready = {'phase':'Running','conditions':conditions(Ready='True')}
    pods = [obj(name, ready, {'containers':[{'name':container}]}, namespace) for namespace,name,container in [
        ('openshift-etcd','etcd-fixture','etcd'), ('openshift-kube-apiserver','kube-apiserver-fixture','kube-apiserver'),
        ('openshift-apiserver','apiserver-fixture','openshift-apiserver'), ('openshift-kube-scheduler','scheduler-fixture','scheduler'),
        ('openshift-kube-controller-manager','controller-fixture','controller'),
        ('openshift-authentication','oauth-fixture','oauth'), ('openshift-ovn-kubernetes','ovnkube-fixture','ovn'),
        ('openshift-dns','dns-fixture','dns'), ('openshift-ingress','router-fixture','router')]]
    pods += [obj(app, {'phase':'Running','containerStatuses':[{'name':'app','restartCount':2 if fault else 1,
              'state': {'waiting':{'reason':'CrashLoopBackOff'}} if fault else {'running':{}}}]},
              ns=ns,uid='fixture-app-uid'),
             obj('completed-fixture-job', {'phase':'Succeeded'}, ns=ns),
             obj('alleged-error-text', {'phase':'Running','conditions':conditions(Ready='True')}, ns=ns)]
    if fault:
        pods.extend([
            obj('second-pod', {'phase': 'Pending'}, ns='other-project', uid='second-uid',
                ownerReferences=[{'kind': 'StatefulSet', 'name': 'fixture-db', 'controller': True}]),
            obj('old-pod', ready, ns=ns, uid='old-current-uid'),
        ])
    put('pods -A', pods)
    event = {'type':'Warning','reason':'FailedMount',
             'message':'mount.nfs: access denied mounting nfs.fixture.invalid:/shared <script>alert(1)</script>',
             'count':4,'lastTimestamp':'2030-01-02T11:55:00Z','firstTimestamp':'2030-01-02T11:50:00Z',
             'metadata': {'uid': 'event-1'},
             'involvedObject':{'namespace':ns,'name':app, 'uid':'fixture-app-uid', 'kind':'Pod'}}
    second = {**event, 'count':3, 'metadata':{'uid':'event-2'},
              'involvedObject':{'namespace':'other-project','name':'second-pod','uid':'second-uid','kind':'Pod'}}
    past = {**event, 'message':event['message'].replace('/shared', '/separate'), 'metadata':{'uid':'event-3'},
            'involvedObject':{'namespace':ns,'name':'old-pod','uid':'old-replaced-uid','kind':'Pod'}}
    put('events -A', [event, event, second, past] if fault else [])
    for resource in ('deployments.apps','statefulsets.apps','daemonsets.apps'):
        put(resource+' -A',[obj(app,{'availableReplicas':0 if fault else 1,'numberAvailable':1,
              'desiredNumberScheduled':1,'observedGeneration':1},{'replicas':1},ns,generation=1)])
    put('persistentvolumes',[obj('fixture-pv',{'phase':'Bound'})])
    put('persistentvolumeclaims -A',[obj('sample-pvc',{'phase':'Bound'},ns=ns,uid='fixture-claim-uid'),
                                      obj('missing-stat-pvc',{'phase':'Bound'},ns=ns,uid='fixture-missing-uid')])
    for resource in ('storageclasses.storage.k8s.io','volumeattachments.storage.k8s.io','csidrivers.storage.k8s.io'):
        put(resource,[obj('fixture-driver')])
    for resource in STATIC:
        put(resource, obj('cluster',{'latestAvailableRevision':3,'nodeStatuses':[{'nodeName':node,'currentRevision':2 if fault else 3}]}),
            'cluster')
    for resource, label in NETWORK.items():
        name = 'default' if label == 'IngressController' else 'cluster'
        put(resource + (' -A' if label in ('IngressController','DNS Operator') else ''),
            [obj(name,{'conditions':conditions(Available='True')},{'defaultNetwork':{'type':'OVNKubernetes'}})])
    for resource in sorted(set(OPTIONAL) & set(commands['oc api-resources -o name'].split())):
        put(resource+' -A', [obj('fixture-operator', {'phase':'Failed' if fault else ('Complete' if 'installplans.' in resource else 'Succeeded')},ns=ns)])
    put('certificatesigningrequests.certificates.k8s.io', [obj('fixture-csr',{}, {'signerName':'kubernetes.io/kubelet-serving'})]
        if fault else [])
    old = '2030-01-02T02:00:00.000000000+00:00 kubelet: failed to pull image fixture.test/old'
    body = '\n'.join([
        '2030-01-02T11:30:00Z kubelet: initialized error handling',
        old,
        *(['2030-01-02T11:55:00Z kubelet: PLEG is not healthy password=fixture-never-publish'] * 3 if fault else []),
    ])
    for service in ('kubelet','crio'):
        commands[f'oc adm node-logs {node} --unit={service} --tail=3000 --since=-24h --output=json'] = body if service == 'kubelet' else ''
    for namespace,name,container in [
        ('openshift-kube-apiserver','kube-apiserver-fixture','kube-apiserver'),
        ('openshift-apiserver','apiserver-fixture','openshift-apiserver')]:
        commands[f'oc logs {name} -n {namespace} -c {container} --timestamps --since=24h --tail=3000']=''
    queries = {'vector(1)':result(series(1)),
               'etcd_server_has_leader':result(series(0 if fault else 1,instance='fixture-etcd')),
               'etcd_mvcc_db_total_size_in_bytes':result(series(104857600,instance='fixture-etcd')),
               'histogram_quantile(0.99, sum by(instance,le) (rate(etcd_disk_backend_commit_duration_seconds_bucket[5m])))':
                   result(series(0.012,instance='fixture-etcd')),
               'increase(etcd_server_leader_changes_seen_total[24h])':result(series(2 if fault else 0,instance='fixture-etcd')),
               'increase(etcd_server_proposals_failed_total[24h])':result(series(0,instance='fixture-etcd'))}
    for label,(query,_) in OS_METRICS.items():
        value = {'CPU (%)':96 if fault else 12, 'Memory (%)':55, 'Root filesystem (%)':33, 'Root inode (%)':9, 'OOM count':int(fault)}.get(label,1)
        queries[query.replace('LOG_HOURS','24h')] = result(series(value,instance='192.0.2.10:9100'))
    for query in POD_TOP.values():
        queries[query] = result(series(1,namespace=ns,pod=app))
    for query in (PVC_USED,PVC_CAPACITY):
        queries[query] = result(series(92 if fault and query == PVC_USED else 35 if query == PVC_USED else 100,
                                       namespace=ns,persistentvolumeclaim='sample-pvc'))
    return {'fixture':True,'now':date,'commands':commands,
            'http':{'/api/v1/query':queries,'/api/v2/alerts':{'':[]}}}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('output',type=Path)
    parser.add_argument('--fault',action='store_true')
    args = parser.parse_args()
    args.output.write_text(json.dumps(build(args.fault),ensure_ascii=False,indent=2),encoding='utf-8')
