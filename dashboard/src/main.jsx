import React, { useEffect, useMemo, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';

const API = import.meta.env.VITE_BOOTGUARD_API || 'http://127.0.0.1:8080/api';
const endpoint = async name => {
  const response = await fetch(`${API}/${name}`);
  if (!response.ok) throw new Error(`${name}: ${response.status}`);
  return response.json();
};
const asArray = value => Array.isArray(value) ? value : [];
const stamp = value => value ? new Date(value).toLocaleString() : 'Unavailable';
const severity = value => ['NORMAL', 'SUSPICIOUS', 'ANOMALOUS'].includes(value) ? value : 'UNKNOWN';

function App() {
  const [data, setData] = useState({});
  const [online, setOnline] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [filter, setFilter] = useState('ALL');
  const [query, setQuery] = useState('');
  const [updated, setUpdated] = useState(null);
  const [selectedIncident, setSelectedIncident] = useState(null);

  const load = async () => {
    const names = ['status', 'summary', 'findings', 'timeline', 'ml', 'report', 'capabilities', 'trust', 'incidents'];
    const results = await Promise.allSettled(names.map(endpoint));
    const next = Object.fromEntries(results.map((result, index) => [names[index], result.status === 'fulfilled' ? result.value : data[names[index]]]));
    const status = results[0];
    setOnline(status.status === 'fulfilled' && next.status?.backend === 'ONLINE');
    setData(next); setLoaded(true); setUpdated(new Date());
  };
  useEffect(() => { load(); const timer = setInterval(load, 3000); return () => clearInterval(timer); }, []);

  const findings = asArray(data.findings);
  const displayed = useMemo(() => findings.filter(item => (filter === 'ALL' || item.classification === filter) && (!query || String(item.where || '').toLowerCase().includes(query.toLowerCase()))), [findings, filter, query]);
  const summary = data.summary || {};
  const trust = data.trust || {};
  const model = data.ml || {};
  const reportMl = data.report?.ml_summary || {};
  const mlStatus = model.status || reportMl.model_status || 'UNAVAILABLE';
  const capabilities = data.capabilities && typeof data.capabilities === 'object' ? data.capabilities : {};
  const timeline = asArray(data.timeline?.events).slice(-12).reverse();
  const incidents = asArray(data.incidents?.incidents);

  return <main>
    <header className="topbar">
      <div><p className="eyebrow">BOSS GNU/Linux · Real-time monitoring</p><h1>BOOTGUARD</h1><p>AI-Assisted Secure Boot &amp; Integrity Monitoring</p></div>
      <div className={`connection ${online ? 'online' : 'offline'}`}>● BACKEND {online ? 'ONLINE' : 'OFFLINE'}<small>Last updated: {updated ? updated.toLocaleTimeString() : '—'}</small></div>
    </header>
    {!online && loaded && <div className="notice">Unable to retrieve live BootGuard telemetry. Previously loaded evidence remains visible when available.</div>}
    {!loaded && <div className="notice">Loading live BootGuard telemetry…</div>}

    <section className="overview">
      <article className="trust-card"><div><small>BOOT TRUST SCORE</small><strong>{Number.isFinite(trust.score) ? `${trust.score} / 100` : 'UNAVAILABLE'}</strong><b>{String(trust.status || 'UNAVAILABLE').replaceAll('_', ' ')}</b></div><div className="gauge" style={{ '--score': `${Math.max(0, Math.min(100, Number(trust.score) || 0))}%` }} /><p>Deterministic evidence summary — not a security guarantee.</p></article>
      <Card label="Events analyzed" value={summary.events_analyzed ?? 0}/><Card label="Expected" value={summary.expected_count ?? 0}/><Card label="Unexplained" value={summary.unexplained_count ?? 0}/><Card label="Suspicious" value={summary.suspicious_count ?? 0}/><Card label="Anomalous" value={summary.anomalous_count ?? 0}/><Card label="ML" value={mlStatus}/>
    </section>

    <section><div className="section-head"><div><p className="eyebrow">ACTIONABLE EVIDENCE</p><h2>Active incidents</h2></div></div><div className="table-wrap"><table><thead><tr><th>Severity</th><th>Decision</th><th>Path</th><th>Score</th><th>Incident</th></tr></thead><tbody>{incidents.map(item => <tr key={item.incident_id} onClick={() => setSelectedIncident(item)}><td><Badge value={item.severity || 'UNKNOWN'}/></td><td>{item.decision || 'UNVERIFIED'}</td><td className="path">{item.affected_paths?.[0] || 'Unavailable'}</td><td>{item.final_risk_score ?? 'Unavailable'}</td><td>{item.incident_id}</td></tr>)}{!incidents.length && <tr><td colSpan="5" className="empty">No incident artifact is available.</td></tr>}</tbody></table></div>{selectedIncident && <IncidentDetail item={selectedIncident} close={() => setSelectedIncident(null)}/>}</section>

    <section><div className="section-head"><div><p className="eyebrow">LIVE EVIDENCE</p><h2>Security findings</h2></div><div className="controls"><input aria-label="Search by path" value={query} onChange={event => setQuery(event.target.value)} placeholder="Search path"/>{['ALL','NORMAL','SUSPICIOUS','ANOMALOUS'].map(item => <button className={filter === item ? 'active' : ''} onClick={() => setFilter(item)} key={item}>{item[0] + item.slice(1).toLowerCase()}</button>)}</div></div>
      <div className="table-wrap"><table><thead><tr><th>Severity</th><th>Time</th><th>Path</th><th>Component</th><th>Integrity</th><th>Rule score</th><th>ML evidence</th><th>Explanation</th></tr></thead><tbody>{displayed.map((item, index) => <tr key={item.event_id || index}><td><Badge value={severity(item.classification)}/></td><td>{stamp(item.timestamp)}</td><td className="path">{item.where || 'Unavailable'}</td><td>{item.component || 'Unavailable'}</td><td>{item.change_detail || 'See explanation'}</td><td>{item.rule_score ?? 'Unavailable'}</td><td>{item.ml_status === 'AVAILABLE' ? item.ml_anomaly_score ?? 'Available' : item.ml_status || 'Unavailable'}</td><td>{asArray(item.why_reasons)[0] || item.unusual_detail || 'No explanation available.'}</td></tr>)}{displayed.length === 0 && <tr><td colSpan="8" className="empty">No report findings match this filter.</td></tr>}</tbody></table></div>
    </section>

    <section className="grid"><Panel title="Security timeline" subtitle="Chronological evidence from the BootGuard timeline artifact"><ol className="timeline">{timeline.map((item, index) => <li key={item.event_id || index}><time>{stamp(item.timestamp)}</time><div><b>{item.type || 'Filesystem event'}</b> <Badge value={severity(item.classification)}/><p className="path">{item.path}</p><p>{item.integrity || 'Integrity unavailable'} · {item.risk || 'Risk unavailable'} · {item.reason || 'No explanation available.'}</p></div></li>)}{timeline.length === 0 && <p className="empty">No timeline artifact is available.</p>}</ol><details><summary>Raw JSON (technical debugging)</summary><pre>{JSON.stringify(data.timeline || {}, null, 2)}</pre></details></Panel>
      <Panel title="System capabilities" subtitle="Observed on this BOSS Linux host; unavailable is not compromise evidence."><div className="capabilities">{['secure_boot','tpm','ima','systemd','journald','apt','dpkg','inotify'].map(name => { const capability = capabilities[name] || {}; return <div key={name}><span>{name.replace('_', ' ')}</span><Badge value={capability.status || 'UNKNOWN'}/><small>{capability.status || 'No capability artifact available.'}</small></div>; })}</div></Panel>
      <Panel title="ML anomaly evidence" subtitle="Observational evidence only"><dl><dt>Model</dt><dd>{model.model_type || model.model || reportMl.model_type || 'Unavailable'}</dd><dt>Status</dt><dd>{mlStatus}</dd><dt>Training observations</dt><dd>{model.training_event_count ?? model.training_samples ?? 'Unavailable'}</dd><dt>Training source</dt><dd>{model.training_source || 'Unavailable'}</dd><dt>Confidence</dt><dd>{model.confidence || 'OBSERVATIONAL'}</dd></dl><p>ML anomaly evidence indicates deviation from learned normal behavior. It is not an attack probability and does not prove malware.</p></Panel>
      <Panel title="Trust score breakdown" subtitle={trust.meaning || 'Deterministic evidence summary — not a security guarantee.'}><ul>{asArray(trust.factors).map((factor, index) => <li key={index}>{factor}</li>)}{!asArray(trust.factors).length && <li>No trust-score artifact is available.</li>}</ul></Panel>
    </section>
    <footer>BootGuard provides integrity monitoring and anomaly evidence. An anomaly is not proof of malware; the ML score is not an attack probability.</footer>
  </main>;
}
function Card({label, value}) { return <article className="metric"><small>{label}</small><strong>{String(value).replaceAll('_', ' ')}</strong></article>; }
function Badge({value}) { return <span className={`badge ${String(value).toLowerCase().replaceAll(/[^a-z]/g, '-')}`}>{value}</span>; }
function Panel({title, subtitle, children}) { return <article className="panel"><p className="eyebrow">{subtitle}</p><h2>{title}</h2>{children}</article>; }
function IncidentDetail({item, close}) { const c=item.correlation || {}; return <article className="panel incident-detail"><button onClick={close}>Close investigation</button><p className="eyebrow">INCIDENT INVESTIGATION · {item.incident_id}</p><h2>{item.decision} · {item.severity}</h2><dl><dt>What changed</dt><dd>{item.affected_paths?.join(', ') || 'Unavailable'} ({item.integrity?.status || 'unknown'})</dd><dt>Why / correlation</dt><dd>{c.reason || 'Unavailable'}</dd><dt>Package evidence</dt><dd>{c.package?.package_name || 'No verified package relationship'}</dd><dt>Journal evidence</dt><dd>{c.journal?.event_count ?? 0} relevant records</dd><dt>Behavioral evidence</dt><dd>{item.deterministic_evidence?.reasons?.join(' ') || 'Unavailable'}</dd><dt>ML evidence</dt><dd>{item.ml_evidence?.status || 'UNAVAILABLE'} {item.ml_evidence?.anomaly_score ?? ''}</dd><dt>Recommendation</dt><dd>{item.recommendation}</dd></dl><p>Process attribution: {item.process_attribution?.status || 'UNAVAILABLE'}.</p></article>; }
createRoot(document.getElementById('root')).render(<App/>);
