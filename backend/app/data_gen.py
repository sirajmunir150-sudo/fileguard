from __future__ import annotations

import hashlib
import random
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd

SEED = 20261207

def generate_records(n=10000, seed=SEED):
    r = random.Random(seed); rows=[]
    depts=['Finance','Engineering','People','Sales','Operations','Research']
    sources=['internal','trusted_partner','public_web','unknown']; channels=['browser','email','usb','chat']
    exts=['pdf','docx','xlsx','png','txt','zip','exe','js','msi']
    for i in range(n):
        label = 'malicious' if i < int(n*.05) else 'risky' if i < int(n*.20) else 'benign'
        ext = r.choice(exts[:6]) if label=='benign' else r.choice(exts[6:]) if label=='malicious' else r.choice(exts)
        domain = r.choice(['intranet.test','partner.test','example.com','unknown.test'])
        if i % 71 == 0: domain='micros0ft-login.test'
        fname=f'{r.choice(["report","invoice","notes","package","brief"])}_{i}.{ext}'
        if i % 113 == 0: fname=f'invoice_{i}.pdf.exe'; ext='exe'
        h=hashlib.sha256(f'fileguard-synthetic-{i//9 if i%9==0 else i}'.encode()).hexdigest()
        if label=='malicious' and i%2==0: status='known_bad'
        else: status=r.choices(['known_good','unknown'],[.45,.55])[0]
        dt=datetime(2026,1,1)+timedelta(minutes=r.randrange(365*24*60))
        if i%53==0: dt=dt.replace(hour=2)
        rows.append({'timestamp':dt.isoformat(),'user_id':f'u{r.randrange(1,251):03}','department':r.choice(depts),'file_name':fname,'file_extension':'.'+ext,'file_size_kb':r.randint(8,120000),'source_url':f'https://{domain}/files/{i}','source_domain':domain,'source_type':r.choices(sources,[.25,.25,.38,.12])[0],'sha256_hash':h,'hash_known_status':status,'digital_signature':r.choices(['valid','invalid','none'],[.62,.08,.30])[0],'approval_status':r.choices(['approved','pending','none'],[.65,.15,.20])[0],'approver_id':f'm{r.randrange(1,30):02}' if r.random()<.65 else None,'download_channel':r.choice(channels),'ground_truth_label':label,'new_domain':i%97==0,'typosquat':'micros0ft' in domain,'unusual_volume':i%89==0})
    return pd.DataFrame(rows)

def save_data():
    root=Path(__file__).resolve().parents[2]/'data'; root.mkdir(exist_ok=True)
    df=generate_records(); df.to_csv(root/'synthetic_downloads.csv',index=False)
    # standalone generated SQLite for the data deliverable
    import sqlite3
    with sqlite3.connect(root/'fileguard_seed.db') as c: df.to_sql('downloads',c,if_exists='replace',index=False)
    return df
if __name__=='__main__': save_data()
