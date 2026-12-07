from __future__ import annotations

from datetime import datetime
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RULES = yaml.safe_load((ROOT / 'config/rules.yaml').read_text())

def decide(record: dict, rules: dict | None = None) -> dict:
    cfg = rules or DEFAULT_RULES
    weights, thresholds = cfg['weights'], cfg['thresholds']
    reasons = []
    def add(key, message):
        if key in weights: reasons.append({'rule': key, 'points': int(weights[key]), 'reason': message})
    source = str(record.get('source_type', 'unknown'))
    domain = str(record.get('source_domain', '')).lower()
    name = str(record.get('file_name', '')).lower()
    ext = str(record.get('file_extension', Path(name).suffix)).lower()
    if source == 'unknown': add('unknown_source', 'Source is not classified')
    if source == 'public_web': add('public_source', 'Public web source requires scrutiny')
    if record.get('new_domain'): add('new_domain', 'Domain is newly observed')
    if record.get('typosquat') or any(token in domain for token in ('micros0ft', 'paypa1', 'g00gle')): add('typosquat', 'Possible lookalike domain')
    if ext in cfg.get('risky_extensions', []): add('risky_extension', f'Executable or script extension: {ext}')
    parts = name.split('.')
    if len(parts) > 2 and parts[-1] in {'exe','scr','bat','cmd','js','vbs'}: add('double_extension', 'Filename contains a deceptive double extension')
    status = record.get('hash_known_status', 'unknown')
    if status == 'known_bad': add('known_bad_hash', 'Hash matches blocked registry')
    elif status == 'unknown': add('unknown_hash', 'Hash has no trusted registry match')
    sig = record.get('digital_signature', 'none')
    if sig == 'invalid': add('invalid_signature', 'Digital signature is invalid')
    elif sig == 'none': add('missing_signature', 'No digital signature supplied')
    if record.get('approval_status', 'none') in ('none','pending'): add('missing_approval', 'Required approval is absent or pending')
    hour = record.get('timestamp')
    if hasattr(hour, 'hour'):
        hour = hour.hour
    if isinstance(hour, str):
        try: hour = datetime.fromisoformat(hour).hour
        except ValueError: hour = None
    if hour is not None and (int(hour) < 6 or int(hour) >= 22): add('off_hours', 'Download occurred outside standard hours')
    if record.get('unusual_volume'): add('unusual_volume', 'User download burst exceeds baseline')
    score = min(100, sum(x['points'] for x in reasons))
    level = 'Critical' if status == 'known_bad' or score >= thresholds['critical'] else 'High' if score >= thresholds['high'] else 'Medium' if score >= thresholds['medium'] else 'Low'
    decision = {'Low':'Allowed','Medium':'Allowed with warning','High':'Quarantined','Critical':'Blocked'}[level]
    approver = {'High':'security_team','Critical':'incident_response'}.get(level)
    if status == 'unknown' and level not in ('Critical',):
        decision = 'Quarantined'
        approver = 'security_team'
    return {'decision': decision, 'risk_score': score, 'level': level, 'reasons': reasons, 'required_approver': approver}
