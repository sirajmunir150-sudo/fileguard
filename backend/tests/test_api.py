import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient

from app.main import app

client=TestClient(app)
def test_stats():
 r=client.get('/api/stats');assert r.status_code==200 and r.json()['total_downloads']==10000
def test_logs_pagination():assert len(client.get('/api/logs?page_size=5').json()['items'])==5
def test_logs_search():assert client.get('/api/logs?search=invoice').json()['total']>0
def test_logs_filter():assert client.get('/api/logs?risk_level=Critical').status_code==200
def test_invalid_sort_rejected():assert client.get('/api/logs?sort=bad').status_code==400
def test_log_detail():assert client.get('/api/logs/1').status_code==200
def test_missing_detail_404():assert client.get('/api/logs/99999999').status_code==404
def test_quarantine_list():assert 'items' in client.get('/api/quarantine').json()
def test_rules_get():assert 'weights' in client.get('/api/rules').json()
def test_insights():assert 'sources' in client.get('/api/insights').json()
def test_audit():assert 'items' in client.get('/api/audit').json()
def test_analyze_validation():assert client.post('/api/analyze',json={'file_name':'bad.exe','sha256_hash':'bad'}).status_code==422
def test_analyze_valid():
 p={'file_name':'notice.exe','sha256_hash':'a'*64,'source_type':'unknown','source_domain':'example.test','hash_known_status':'unknown','digital_signature':'none','approval_status':'none'}
 x=client.post('/api/analyze',json=p);assert x.status_code==200 and 'reasons' in x.json()
def test_simulation_metrics():
 p=client.post('/api/simulate');assert p.status_code==200 and p.json()['records']==10000 and 'confusion_matrix' in p.json() and 'mean_review_hours' in p.json()
def test_quarantine_approve_updates_state_and_audit():
    item=client.get('/api/quarantine').json()['items'][0]
    result=client.post(f"/api/quarantine/{item['id']}/approve")
    assert result.status_code==200
    assert client.get(f"/api/logs/{item['id']}").json()['decision']=='Approved'
    assert any(event['item_id']==item['id'] for event in client.get('/api/audit').json()['items'])
def test_quarantine_reject_updates_state():
    item=client.get('/api/quarantine').json()['items'][0]
    assert client.post(f"/api/quarantine/{item['id']}/reject").status_code==200
    assert client.get(f"/api/logs/{item['id']}").json()['decision']=='Rejected'

def test_csv_export():
    response = client.get('/api/logs/export.csv?search=invoice')
    assert response.status_code == 200
    assert response.headers['content-type'].startswith('text/csv')
    assert 'file_name' in response.text


def test_rules_reject_invalid_threshold_order():
    current = client.get('/api/rules').json()
    current['thresholds'] = {'medium': 70, 'high': 50, 'critical': 90}
    assert client.put('/api/rules', json=current).status_code == 422
