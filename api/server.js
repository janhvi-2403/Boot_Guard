import express from 'express';
import cors from 'cors';
import fs from 'node:fs';
import path from 'node:path';

const root = process.env.BOOTGUARD_DATA_DIR || '/var/lib/bootguard';
const log = process.env.BOOTGUARD_LOG || '/var/log/bootguard/events.jsonl';
function readJson(name, fallback = {}) { try { const value = JSON.parse(fs.readFileSync(path.join(root, name), 'utf8')); return value && typeof value === 'object' ? value : fallback; } catch { return fallback; } }
function events() { try { return fs.readFileSync(log, 'utf8').trim().split('\n').filter(Boolean).flatMap(line => { try { return [JSON.parse(line)]; } catch { return []; } }); } catch { return []; } }
const report = () => readJson('reports/security_report.json', {});
const incidents = () => readJson('incidents/incidents.json', {schema_version: 1, incidents: []});
const array = value => Array.isArray(value) ? value : [];

export function createApp() {
 const app = express();
 app.disable('x-powered-by');
 app.use(cors({origin: process.env.BOOTGUARD_CORS_ORIGIN || 'http://localhost:5173'}));
 // Fixed BootGuard artifacts only: no user-controlled paths or command execution.
 app.get('/api/status', (_,res)=>res.json({backend:'ONLINE', monitoring: events().length ? 'EVENTS_AVAILABLE' : 'NO_EVENTS_YET', report_available:Object.keys(report()).length>0, canonical_data_dir: root}));
 app.get('/api/events', (_,res)=>res.json(events()));
 app.get('/api/events/:id', (req,res)=>{const item=events().find(e=>e.event_id===req.params.id); item?res.json(item):res.status(404).json({error:'event not found'});});
 app.get('/api/report', (_,res)=>res.json(report()));
 app.get('/api/summary', (_,res)=>res.json(report().analysis_summary || {}));
 app.get('/api/findings', (_,res)=>res.json(array(report().findings)));
 app.get('/api/timeline', (_,res)=>{const timeline=readJson('timeline/security_timeline.json',{schema_version:2,events:[]});res.json({...timeline,events:array(timeline.events)});});
 app.get('/api/ml', (_,res)=>res.json(readJson('models/ml_model_metadata.json',{status:'UNAVAILABLE'})));
 app.get('/api/profile', (_,res)=>res.json(readJson('state/behavior_profile.json',{})));
 app.get('/api/capabilities', (_,res)=>res.json(readJson('state/capabilities.json',{status:'UNAVAILABLE'})));
 const trust=(_,res)=>res.json(readJson('state/trust_score.json',{status:'UNAVAILABLE'}));
 app.get('/api/trust-score', trust);
 app.get('/api/trust', trust);
 app.get('/api/integrity', (_,res)=>res.json(report().analysis_summary?.status_distribution || {}));
 app.get('/api/incidents', (_,res)=>res.json(incidents()));
 app.get('/api/incidents/:id', (req,res)=>{const item=array(incidents().incidents).find(value=>value.incident_id===req.params.id); item?res.json(item):res.status(404).json({error:'incident not found'});});
 return app;
}
if(process.env.NODE_ENV!=='test') createApp().listen(process.env.PORT || 8080, '127.0.0.1', ()=>console.log('BootGuard API listening locally'));
