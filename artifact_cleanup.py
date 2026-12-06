"""Delete only this run's three allowlisted synthetic artifacts; never log auth."""
import json
import os
import urllib.request


def main():
    repo=os.environ['GITHUB_REPOSITORY'];run=os.environ['GITHUB_RUN_ID']
    assert repo=='DKR7777/sqlite-rsync-synthetic-lab' and run.isdigit()
    allowed={'synthetic-'+name+'-'+run for name in ('copy-source','copy-replica','stop-source')}
    token=os.environ['GITHUB_TOKEN']
    headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'}
    base='https://api.github.com/repos/'+repo
    def call(path,method='GET'):
        req=urllib.request.Request(base+path,headers=headers,method=method)
        with urllib.request.urlopen(req,timeout=20) as r:
            assert r.url==base+path,'unexpected_redirect'
            return r.status,r.read()
    path='/actions/runs/'+run+'/artifacts?per_page=100'
    _,raw=call(path);items=json.loads(raw)['artifacts'];deleted=0
    for item in items:
        if item['name'] not in allowed:continue
        assert item['workflow_run']['id']==int(run)
        status,_=call('/actions/artifacts/'+str(int(item['id'])),'DELETE')
        assert status==204;deleted+=1
    _,raw=call(path)
    assert not any(x['name'] in allowed for x in json.loads(raw)['artifacts']),'artifacts_remaining'
    print('ARTIFACT_CLEANUP_JSON='+json.dumps({'deleted':deleted,'remaining_allowlisted':0,'scope':'this_run_synthetic_only'}))


if __name__=='__main__':
    try:main()
    except Exception as e:
        print('ARTIFACT_CLEANUP_JSON='+json.dumps({'status':'failed','error_class':type(e).__name__}))
        raise SystemExit(1)
