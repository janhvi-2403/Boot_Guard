import sys, tempfile, unittest
from datetime import datetime, timezone
from pathlib import Path
SRC=Path(__file__).resolve().parent.parent; sys.path.insert(0,str(SRC))
from capabilities import collect_capabilities
from timeline_engine import build_timeline, save_timeline, load_timeline
from trust_score import calculate_trust_score
from event_loader import SecurityEvent
from anomaly_detector import AnomalyResult
from incident_engine import build_incident, save_incidents, load_incidents
class TestPhase4(unittest.TestCase):
 def test_capability_schema(self):
  caps=collect_capabilities(); self.assertTrue({'secure_boot','tpm','ima'}<=caps.keys())
 def test_timeline_round_trip(self):
  event=SecurityEvent(2,'x',datetime.now(timezone.utc),'T','test',[],'/boot/x','UNCHANGED',None,None,'LOW',0,'',{})
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'timeline.json'; save_timeline(build_timeline([event]),p); self.assertEqual(load_timeline(p)['events'][0]['event_id'],'x')
 def test_trust_score_is_bounded(self):
  r=AnomalyResult('ANOMALOUS',90,'x','/boot/x',datetime.now(timezone.utc).isoformat())
  value=calculate_trust_score([r],False,{}); self.assertGreaterEqual(value['score'],0); self.assertLessEqual(value['score'],100)
 def test_incident_is_auditable_and_round_trips(self):
  event=SecurityEvent(2,'event-1',datetime.now(timezone.utc),'INTEGRITY_CHECK','test',['CREATE'],'/boot/demo','UNTRACKED',None,'abc','MEDIUM',50,'unknown file',{})
  result=AnomalyResult('SUSPICIOUS',25,'event-1','/boot/demo',event.timestamp.isoformat())
  incident=build_incident(event,result,{'classification':'UNEXPLAINED','confidence':'MEDIUM','reason':'No matching package transaction.'},{})
  self.assertEqual(incident['schema_version'],1); self.assertEqual(incident['decision'],'SUSPICIOUS')
  self.assertEqual(incident['process_attribution']['status'],'UNAVAILABLE')
  with tempfile.TemporaryDirectory() as d:
   path=Path(d)/'incidents.json'; save_incidents([incident],path); self.assertEqual(load_incidents(path)['incidents'][0]['incident_id'],incident['incident_id'])
if __name__=='__main__': unittest.main()
