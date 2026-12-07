from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd
import yaml
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import create_engine, text

from .core import DEFAULT_RULES, decide
from .data_gen import generate_records

DB_URL=os.getenv('DATABASE_URL','sqlite:///./fileguard.db')
engine=create_engine(DB_URL, connect_args={'check_same_thread':False} if DB_URL.startswith('sqlite') else {})
app=FastAPI(title='FileGuard Security API',version='1.0.0',description='Defensive synthetic download-risk workflow API')
app.add_middleware(CORSMiddleware,allow_origins=os.getenv('CORS_ORIGINS','http://localhost:5173').split(','),allow_methods=['*'],allow_headers=['*'])
RULES=DEFAULT_RULES

with engine.begin() as c:
 c.execute(text('''CREATE TABLE IF NOT EXISTS logs (id INTEGER PRIMARY KEY, timestamp TEXT, user_id TEXT, department TEXT, file_name TEXT, file_extension TEXT, file_size_kb INTEGER, source_url TEXT, source_domain TEXT, source_type TEXT, sha256_hash TEXT, hash_known_status TEXT, digital_signature TEXT, approval_status TEXT, approver_id TEXT, download_channel TEXT, ground_truth_label TEXT, new_domain INTEGER, typosquat INTEGER, unusual_volume INTEGER, risk_score INTEGER, risk_level TEXT, decision TEXT, reasons TEXT)'''))
 c.execute(text('CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, item_id INTEGER, actor TEXT, action TEXT, reason TEXT, created_at TEXT)'))
 if c.execute(text('select count(*) from logs')).scalar()==0:
  df=generate_records()
  for _, row in df.iterrows():
   rec=row.to_dict(); result=decide(rec)
   rec.update(risk_score=result['risk_score'],risk_level=result['level'],decision=result['decision'],reasons=json.dumps(result['reasons']))
   rec={k:(int(v) if k in ('new_domain','typosquat','unusual_volume') else v) for k,v in rec.items()}
   c.execute(text('INSERT INTO logs(timestamp,user_id,department,file_name,file_extension,file_size_kb,source_url,source_domain,source_type,sha256_hash,hash_known_status,digital_signature,approval_status,approver_id,download_channel,ground_truth_label,new_domain,typosquat,unusual_volume,risk_score,risk_level,decision,reasons) VALUES (:timestamp,:user_id,:department,:file_name,:file_extension,:file_size_kb,:source_url,:source_domain,:source_type,:sha256_hash,:hash_known_status,:digital_signature,:approval_status,:approver_id,:download_channel,:ground_truth_label,:new_domain,:typosquat,:unusual_volume,:risk_score,:risk_level,:decision,:reasons)'),rec)

class FileRecord(BaseModel):
 timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
 user_id: str='demo-user'; department: str='Engineering'; file_name: str
 file_extension: str | None=None; file_size_kb: int=Field(default=1,ge=0,le=10_000_000)
 source_url: str='https://example.com/file'; source_domain: str='example.com'
 source_type: str='public_web'; sha256_hash: str=Field(pattern=r'^[a-fA-F0-9]{64}$')
 hash_known_status: str='unknown'; digital_signature: str='none'; approval_status: str='none'
 approver_id: str | None=None; download_channel: str='browser'; new_domain: bool=False; typosquat: bool=False; unusual_volume: bool=False
class RulePayload(BaseModel):
    weights: dict[str, int]
    thresholds: dict[str, int]
    risky_extensions: list[str]

    @field_validator('weights')
    @classmethod
    def validate_weights(cls, value):
        allowed = set(DEFAULT_RULES['weights'])
        if set(value) - allowed:
            raise ValueError('Unknown risk rule key')
        if any(weight < 0 or weight > 100 for weight in value.values()):
            raise ValueError('Rule weights must be between 0 and 100')
        return value

    @field_validator('thresholds')
    @classmethod
    def validate_thresholds(cls, value):
        if not {'medium', 'high', 'critical'} <= set(value):
            raise ValueError('medium, high, and critical thresholds are required')
        if not (0 < value['medium'] < value['high'] < value['critical'] <= 100):
            raise ValueError('Thresholds must ascend and remain at or below 100')
        return value

def rows(sql,params=None):
 with engine.connect() as c: return [dict(x._mapping) for x in c.execute(text(sql),params or {}).fetchall()]
@app.get('/api/stats')
def stats():
 data=rows('SELECT risk_level, COUNT(*) n FROM logs GROUP BY risk_level'); counts={x['risk_level']:x['n'] for x in data}
 total=sum(counts.values()); blocked=rows("SELECT count(*) n FROM logs WHERE decision='Blocked'")[0]['n']; quarantine=rows("SELECT count(*) n FROM logs WHERE decision='Quarantined'")[0]['n']
 avg=rows('SELECT avg(risk_score) a FROM logs')[0]['a'] or 0
 trend_frame=pd.read_sql('SELECT timestamp,risk_level FROM logs',engine)
 trend_frame['date']=pd.to_datetime(trend_frame.timestamp).dt.date
 last_days=sorted(trend_frame.date.unique())[-7:]
 trend=[]
 for day in last_days:
  daily=trend_frame[trend_frame.date==day]
  trend.append({'day':day.strftime('%b %d'),'downloads':len(daily),'risky':int(daily.risk_level.isin(['High','Critical']).sum())})
 return {'total_downloads':total,'blocked':blocked,'quarantined':quarantine,'avg_risk':round(avg,1),'risk_distribution':counts,'detection_rate':round((blocked+quarantine)/total*100,1) if total else 0,'trend':trend,'recent':rows("SELECT id,file_name,source_domain,risk_level,risk_score,decision,timestamp FROM logs WHERE risk_level IN ('High','Critical') ORDER BY id DESC LIMIT 8")}
@app.get('/api/logs')
def logs(search:str='',risk_level:str='',department:str='',page:int=Query(1,ge=1),page_size:int=Query(25,ge=1,le=200),sort:str='id',direction:str='desc'):
 allowed={'id','timestamp','risk_score','file_name','department'}
 if sort not in allowed: raise HTTPException(400,'Unsupported sort field')
 clauses=[]; p={}
 if search: clauses.append('(file_name LIKE :q OR source_domain LIKE :q OR user_id LIKE :q)'); p['q']=f'%{search}%'
 if risk_level: clauses.append('risk_level=:level'); p['level']=risk_level
 if department: clauses.append('department=:dept'); p['dept']=department
 where=(' WHERE '+' AND '.join(clauses)) if clauses else ''
 total=rows('SELECT count(*) n FROM logs'+where,p)[0]['n']; p.update(limit=page_size,offset=(page-1)*page_size)
 items=rows(f'SELECT * FROM logs{where} ORDER BY {sort} {"ASC" if direction.lower()=="asc" else "DESC"} LIMIT :limit OFFSET :offset',p)
 for item in items: item['reasons']=json.loads(item['reasons'])
 return {'items':items,'total':total,'page':page,'page_size':page_size}
@app.get('/api/logs/export.csv')
def export_logs_csv(search:str='',risk_level:str='',department:str=''):
 clauses=[]; params={}
 if search:
  clauses.append('(file_name LIKE :q OR source_domain LIKE :q OR user_id LIKE :q)'); params['q']=f'%{search}%'
 if risk_level:
  clauses.append('risk_level=:level'); params['level']=risk_level
 if department:
  clauses.append('department=:department'); params['department']=department
 where=' WHERE '+' AND '.join(clauses) if clauses else ''
 frame=pd.read_sql('SELECT id,timestamp,user_id,department,file_name,file_extension,file_size_kb,source_url,source_domain,source_type,sha256_hash,hash_known_status,digital_signature,approval_status,download_channel,risk_score,risk_level,decision FROM logs'+where,engine,params=params)
 return Response(frame.to_csv(index=False),media_type='text/csv',headers={'Content-Disposition':'attachment; filename="fileguard-logs.csv"'})

@app.get('/api/logs/{log_id}')
def log_detail(log_id:int):
 items=rows('SELECT * FROM logs WHERE id=:id',{'id':log_id})
 if not items: raise HTTPException(404,'Log not found')
 items[0]['reasons']=json.loads(items[0]['reasons']); return items[0]
@app.post('/api/analyze')
def analyze(record:FileRecord):
 data=record.model_dump(); result=decide(data,RULES); result['workflow']=['Requested','Checked',result['decision']]
 return result
@app.get('/api/quarantine')
def quarantine():
 items=rows("SELECT * FROM logs WHERE decision='Quarantined' ORDER BY risk_score DESC LIMIT 1000")
 total=rows("SELECT count(*) n FROM logs WHERE decision='Quarantined'")[0]['n']
 for x in items: x['reasons']=json.loads(x['reasons'])
 return {'items':items,'total':total}
def review(log_id:int,action:str,actor:str='security-analyst',reason:str='Reviewed in demo queue'):
 with engine.begin() as c:
  found=c.execute(text('SELECT id,decision FROM logs WHERE id=:id'),{'id':log_id}).first()
  if not found: raise HTTPException(404,'Quarantine item not found')
  if found.decision != 'Quarantined': raise HTTPException(409,'Item is no longer awaiting review')
  c.execute(text('INSERT INTO audit(item_id,actor,action,reason,created_at) VALUES (:id,:actor,:action,:reason,:at)'),{'id':log_id,'actor':actor,'action':action,'reason':reason,'at':datetime.now(UTC).isoformat()})
  c.execute(text('UPDATE logs SET decision=:decision, approval_status=:status WHERE id=:id'),{'id':log_id,'decision':action,'status':action.lower()})
 return {'id':log_id,'status':action,'actor':actor,'reason':reason}
@app.post('/api/quarantine/{log_id}/approve')
def approve(log_id:int): return review(log_id,'Approved')
@app.post('/api/quarantine/{log_id}/reject')
def reject(log_id:int): return review(log_id,'Rejected')
@app.get('/api/rules')
def get_rules(): return RULES
@app.put('/api/rules')
def put_rules(payload:RulePayload):
 global RULES
 RULES=payload.model_dump()
 rules_path=Path(__file__).resolve().parents[1]/'config'/'rules.yaml'
 rules_path.write_text(yaml.safe_dump(RULES,sort_keys=False),encoding='utf-8')
 return RULES
@app.post('/api/simulate')
def simulate(payload:RulePayload|None=None):
 cfg=payload.model_dump() if payload else RULES; df=generate_records(); y=[]; pred=[]; decisions=[]; review_hours=[]
 for rec in df.to_dict('records'):
  out=decide(rec,cfg); y.append(rec['ground_truth_label']!='benign'); pred.append(out['decision'] in ('Quarantined','Blocked')); decisions.append(out['decision'])
  if out['decision']=='Quarantined': review_hours.append(1.0 + (out['risk_score']/100)*3.0)
 tp=sum(a and b for a,b in zip(y,pred)); fp=sum((not a) and b for a,b in zip(y,pred)); fn=sum(a and not b for a,b in zip(y,pred)); tn=len(y)-tp-fp-fn
 precision=tp/(tp+fp) if tp+fp else 0; recall=tp/(tp+fn) if tp+fn else 0
 return {'records':len(y),'precision':round(precision,4),'recall':round(recall,4),'f1':round(2*precision*recall/(precision+recall),4) if precision+recall else 0,'false_positive_rate':round(fp/(fp+tn),4) if fp+tn else 0,'false_negative_rate':round(fn/(fn+tp),4) if fn+tp else 0,'confusion_matrix':{'tn':tn,'fp':fp,'fn':fn,'tp':tp},'high_critical':tp+fp,'blocked':decisions.count('Blocked'),'quarantined':decisions.count('Quarantined'),'mean_review_hours':round(sum(review_hours)/len(review_hours),2) if review_hours else 0,'review_time_note':'Deterministic estimate: 1–4 hours by score; illustrative, not measured SLA.','config':cfg}
@app.get('/api/audit')
def audit(): return {'items':rows('SELECT * FROM audit ORDER BY id DESC LIMIT 300')}
@app.get('/api/insights')
def insights():
 df=pd.read_sql('SELECT * FROM logs',engine)
 by=lambda col:df.groupby(col).agg(count=('id','count'),avg_risk=('risk_score','mean')).reset_index().round(1).to_dict('records')
 df['hour']=pd.to_datetime(df.timestamp).dt.hour
 df['period']=df.hour.apply(lambda h:'Off-hours' if h<6 or h>=22 else 'Business hours')
 return {'sources':by('source_type'),'extensions':by('file_extension'),'departments':by('department'),'channels':by('download_channel'),'time':by('period'),'domains':df.groupby('source_domain').agg(count=('id','count'),avg_risk=('risk_score','mean')).reset_index().sort_values('avg_risk',ascending=False).head(8).round(1).to_dict('records'),'approval_gaps':int(df.approval_status.isin(['none','pending']).sum())}
