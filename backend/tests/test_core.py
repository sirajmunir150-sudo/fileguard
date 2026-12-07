import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app.core import DEFAULT_RULES, decide

BASE={'file_name':'memo.pdf','file_extension':'.pdf','source_type':'internal','source_domain':'intranet.test','hash_known_status':'known_good','digital_signature':'valid','approval_status':'approved','timestamp':'2026-01-05T12:00:00','new_domain':False,'typosquat':False,'unusual_volume':False}
def test_known_bad_always_critical():
 x=decide(BASE|{'hash_known_status':'known_bad'});assert x['level']=='Critical' and x['decision']=='Blocked'
def test_unknown_hash_scores(): assert any(r['rule']=='unknown_hash' for r in decide(BASE|{'hash_known_status':'unknown'})['reasons'])
def test_unknown_source_scores(): assert 'unknown_source' in [r['rule'] for r in decide(BASE|{'source_type':'unknown'})['reasons']]
def test_public_source_scores(): assert 'public_source' in [r['rule'] for r in decide(BASE|{'source_type':'public_web'})['reasons']]
def test_new_domain_scores(): assert 'new_domain' in [r['rule'] for r in decide(BASE|{'new_domain':True})['reasons']]
def test_typosquat_flag_scores(): assert 'typosquat' in [r['rule'] for r in decide(BASE|{'typosquat':True})['reasons']]
def test_lookalike_domain_detected(): assert 'typosquat' in [r['rule'] for r in decide(BASE|{'source_domain':'paypa1-login.test'})['reasons']]
def test_risky_extension_scores(): assert 'risky_extension' in [r['rule'] for r in decide(BASE|{'file_extension':'.exe'})['reasons']]
def test_double_extension_scores(): assert 'double_extension' in [r['rule'] for r in decide(BASE|{'file_name':'invoice.pdf.exe','file_extension':'.exe'})['reasons']]
def test_invalid_signature_scores(): assert 'invalid_signature' in [r['rule'] for r in decide(BASE|{'digital_signature':'invalid'})['reasons']]
def test_no_signature_scores(): assert 'missing_signature' in [r['rule'] for r in decide(BASE|{'digital_signature':'none'})['reasons']]
def test_missing_approval_scores(): assert 'missing_approval' in [r['rule'] for r in decide(BASE|{'approval_status':'none'})['reasons']]
def test_pending_approval_scores(): assert 'missing_approval' in [r['rule'] for r in decide(BASE|{'approval_status':'pending'})['reasons']]
def test_off_hours_scores(): assert 'off_hours' in [r['rule'] for r in decide(BASE|{'timestamp':'2026-01-05T02:00:00'})['reasons']]
def test_normal_hours_no_off_hours(): assert 'off_hours' not in [r['rule'] for r in decide(BASE)['reasons']]
def test_unusual_volume_scores(): assert 'unusual_volume' in [r['rule'] for r in decide(BASE|{'unusual_volume':True})['reasons']]
def test_score_capped_at_100(): assert decide(BASE|{'hash_known_status':'known_bad','typosquat':True})['risk_score']==100
def test_high_is_quarantined(): assert decide(BASE|{'file_name':'tool.exe','file_extension':'.exe','digital_signature':'invalid','approval_status':'none'})['decision']=='Quarantined'
def test_low_is_allowed(): assert decide(BASE)['decision']=='Allowed'
def test_medium_warning(): assert decide(BASE|{'hash_known_status':'known_good','source_type':'public_web','approval_status':'none','file_extension':'.exe'})['decision']=='Allowed with warning'
def test_reasons_have_explanations(): assert all({'rule','points','reason'}<=r.keys() for r in decide(BASE|{'source_type':'unknown'})['reasons'])
def test_new_rule_weight_respected():
 c={**DEFAULT_RULES,'weights':{**DEFAULT_RULES['weights'],'unknown_source':20}}
 assert next(r for r in decide(BASE|{'source_type':'unknown'},c)['reasons'] if r['rule']=='unknown_source')['points']==20
def test_threshold_can_change_level():
 c={**DEFAULT_RULES,'thresholds':{'medium':10,'high':40,'critical':80}}
 assert decide(BASE|{'source_type':'unknown'},c)['level']=='Medium'
def test_timestamp_datetime_accepted():
 from datetime import datetime
 assert decide(BASE|{'timestamp':datetime(2026,1,1,23)})['risk_score']>=8
def test_result_contract(): assert {'decision','risk_score','level','reasons','required_approver'}<=decide(BASE).keys()
def test_approver_required_for_high():
 x=decide(BASE|{'file_name':'x.exe','file_extension':'.exe','digital_signature':'invalid','approval_status':'none'});assert x['required_approver']=='security_team'
def test_critical_requires_incident_response():assert decide(BASE|{'hash_known_status':'known_bad'})['required_approver']=='incident_response'
def test_extension_from_filename_fallback():
 x=BASE.copy();x.pop('file_extension');assert decide(x)['risk_score']<30
def test_hash_known_good_no_hash_penalty(): assert 'unknown_hash' not in [r['rule'] for r in decide(BASE)['reasons']]
def test_unknown_hash_is_quarantined_even_with_low_score():
    result=decide(BASE|{'hash_known_status':'unknown'})
    assert result['decision']=='Quarantined'
    assert result['required_approver']=='security_team'
