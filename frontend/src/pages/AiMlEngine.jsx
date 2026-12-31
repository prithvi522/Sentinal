import { useCallback, useEffect, useState } from 'react';
import { Activity, BrainCircuit, Database, Play, RefreshCw, Save, Upload } from 'lucide-react';
import AppShell from '../components/AppShell';
import { useAuth } from '../context/AuthContext';
import { api } from '../lib/api';

const MODEL_TYPES = ['ISOLATION_FOREST', 'RANDOM_FOREST'];
const CATEGORIES = ['DDOS', 'BOTNET_C2', 'DGA_DNS_TUNNELLING', 'ENCRYPTED_TRAFFIC_ANOMALY', 'RECONNAISSANCE', 'DATA_EXFILTRATION', 'ANOMALOUS_NETWORK_BEHAVIOR'];
const FIELDS = [
  ['minimum_observations', 'Minimum observations', 'int'],
  ['maximum_training_observations', 'Maximum training observations', 'int'],
  ['minimum_capture_groups', 'Minimum capture groups', 'int'],
  ['model_estimators', 'Tree estimators', 'int'],
  ['model_max_samples', 'Isolation Forest max samples', 'int'],
  ['model_max_depth', 'Random Forest max depth', 'int'],
  ['inference_batch_size', 'Inference batch size', 'int'],
  ['maximum_queue_size', 'Maximum inference queue', 'int'],
  ['model_retention', 'Model retention', 'int'],
  ['maximum_model_artifact_bytes', 'Maximum model artifact size (bytes)', 'int'],
  ['maximum_labelled_records', 'Maximum labelled records', 'int'],
  ['assessment_retention', 'Assessment retention', 'int'],
  ['alert_cooldown_seconds', 'Alert cooldown (seconds)', 'int'],
  ['evidence_correlation_window_seconds', 'Evidence correlation window (seconds)', 'int'],
  ['metrics_publish_interval_vectors', 'Metrics publishing interval (vectors)', 'int'],
  ['random_seed', 'Training seed', 'int'],
  ['anomaly_threshold', 'Anomaly threshold', 'float'],
  ['classification_minimum_raw_vote_fraction', 'Raw vote fraction threshold', 'float'],
];
const emptyDraft = () => ({
  inference_enabled: false,
  enabled_model_types: '',
  enabled_threat_categories: '',
  ...Object.fromEntries(FIELDS.map((item) => [item[0], ''])),
});
const panel = 'rounded-xl border border-white/10 bg-[#091426]/80 p-4';
const valueText = (value) => value === null || value === undefined ? 'Unavailable' : String(value);
function Badge({ children }) {
  const good = ['READY', 'CONFIGURED', 'ACTIVE', 'COMPLETED', 'CAPTURE_HOLDOUT_EVALUATED', 'BASELINE_REVIEWED'].includes(String(children || '').toUpperCase());
  return <span className={'rounded-full border px-2 py-1 text-[10px] ' + (good ? 'border-emerald-400/30 bg-emerald-400/10 text-emerald-200' : 'border-amber-400/25 bg-amber-400/10 text-amber-100')}>{children || 'UNAVAILABLE'}</span>;
}
function Message({ children }) {
  return children ? <div role="status" className="rounded-lg border border-amber-400/25 bg-amber-400/10 p-3 text-sm text-amber-100">{children}</div> : null;
}
function errorText(error) {
  const detail = error && error.response && error.response.data && error.response.data.detail;
  if (Array.isArray(detail)) return detail.map((item) => {
    const path = Array.isArray(item.loc) ? item.loc.filter((part) => part !== 'body').join('.') : 'configuration';
    return (path || 'configuration') + ': ' + (item.msg || 'invalid value');
  }).join(' · ');
  return typeof detail === 'string' ? detail : error.message || 'Request failed.';
}
function configDraft(config) {
  if (!config) return null;
  const result = Object.assign({}, config);
  result.enabled_model_types = (config.enabled_model_types || []).join(', ');
  result.enabled_threat_categories = (config.enabled_threat_categories || []).join(', ');
  FIELDS.forEach(([key]) => { result[key] = String(config[key] ?? ''); });
  return result;
}
function Metric({ label, value, note }) {
  return <div className="rounded-lg border border-white/10 bg-black/20 p-3">
    <p className="text-[10px] uppercase text-white/45">{label}</p>
    <p className="mt-1 break-all text-sm font-semibold text-cyan">{valueText(value)}</p>
    {note && <p className="mt-1 text-[10px] text-white/40">{note}</p>}
  </div>;
}

export default function AiMlEngine() {
  const { user } = useAuth();
  const admin = String(user && user.role || '').toLowerCase() === 'admin';
  const [status, setStatus] = useState(null);
  const [configuration, setConfiguration] = useState(null);
  const [draft, setDraft] = useState(emptyDraft);
  const [draftReady, setDraftReady] = useState(false);
  const [models, setModels] = useState([]);
  const [jobs, setJobs] = useState([]);
  const [datasets, setDatasets] = useState([]);
  const [lifecycle, setLifecycle] = useState({});
  const [captures, setCaptures] = useState([]);
  const [assessments, setAssessments] = useState([]);
  const [selectedCaptures, setSelectedCaptures] = useState([]);
  const [baselineVersion, setBaselineVersion] = useState('');
  const [baselineNotes, setBaselineNotes] = useState('');
  const [baselineAttested, setBaselineAttested] = useState(false);
  const [labelJson, setLabelJson] = useState('');
  const [labelSource, setLabelSource] = useState('');
  const [labelNotes, setLabelNotes] = useState('');
  const [labelsAttested, setLabelsAttested] = useState(false);
  const [registrationVersion, setRegistrationVersion] = useState('');
  const [registrationName, setRegistrationName] = useState('');
  const [registrationSource, setRegistrationSource] = useState('');
  const [registrationLicense, setRegistrationLicense] = useState('');
  const [sourceFileName, setSourceFileName] = useState('');
  const [sourceFileSha256, setSourceFileSha256] = useState('');
  const [registrationAttested, setRegistrationAttested] = useState(false);
  const [datasetVersions, setDatasetVersions] = useState([]);
  const [modelVersion, setModelVersion] = useState('');
  const [historicalCapture, setHistoricalCapture] = useState('');
  const [message, setMessage] = useState('');
  const [errors, setErrors] = useState([]);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async (quiet) => {
    if (!quiet) setLoading(true);
    try {
      const tasks = [
        api.get('/unidirectional/ai-ml/status'),
        api.get('/unidirectional/ai-ml/models?limit=100'),
        api.get('/unidirectional/ai-ml/assessments?limit=100'),
        api.get('/unidirectional/captures?limit=100'),
        api.get('/unidirectional/ai-ml/configuration'),
      ];
      if (admin) {
        tasks.push(api.get('/unidirectional/ai-ml/jobs?limit=100'));
        tasks.push(api.get('/unidirectional/ai-ml/datasets?limit=100'));
      }
      const data = await Promise.all(tasks);
      setStatus(data[0].data);
      setModels(data[1].data.items || []);
      setAssessments(data[2].data.items || []);
      setCaptures((data[3].data.items || []).filter((item) => item.status === 'COMPLETED'));
      setConfiguration(data[4].data);
      if (admin) {
        setJobs(data[5].data.items || []);
        setDatasets(data[6].data.items || []);
        if (!draftReady) {
          const existing = configDraft(data[4].data.configuration);
          if (existing) setDraft(existing);
          setDraftReady(true);
        }
      }
      if (!quiet) setMessage('');
    } catch (error) {
      setMessage(errorText(error));
    } finally {
      if (!quiet) setLoading(false);
    }
  }, [admin, draftReady]);

  useEffect(() => { load(false); }, [load]);
  useEffect(() => {
    const timer = window.setInterval(() => load(true), 8000);
    return () => window.clearInterval(timer);
  }, [load]);

  function setField(key, value) {
    setDraft((current) => Object.assign({}, current, { [key]: value }));
    setErrors((current) => current.filter((item) => item.path !== key));
  }
  function buildConfiguration() {
    const payload = Object.assign({}, draft, {
      enabled_model_types: String(draft.enabled_model_types || '').split(',').map((item) => item.trim()).filter(Boolean),
      enabled_threat_categories: String(draft.enabled_threat_categories || '').split(',').map((item) => item.trim()).filter(Boolean),
      inference_enabled: Boolean(draft.inference_enabled),
    });
    const invalid = [];
    FIELDS.forEach(([key, label, kind]) => {
      const text = String(draft[key] ?? '').trim();
      if (!text) {
        invalid.push({ path: key, message: label + ' is required.' });
        return;
      }
      if (kind === 'int' && !/^-?\d+$/.test(text)) {
        invalid.push({ path: key, message: label + ' must be an integer.' });
        return;
      }
      const number = Number(text);
      if (!Number.isFinite(number)) invalid.push({ path: key, message: label + ' must be finite.' });
      else payload[key] = number;
    });
    if (!payload.enabled_model_types.length) invalid.push({ path: 'enabled_model_types', message: 'Choose a supported model type.' });
    if (invalid.length) {
      setErrors(invalid);
      throw new Error('Complete the required fields before saving.');
    }
    return payload;
  }
  async function save(event) {
    event.preventDefault();
    setMessage('');
    setErrors([]);
    let payload;
    try { payload = buildConfiguration(); } catch (error) { setMessage(error.message); return; }
    setBusy(true);
    try {
      const response = await api.put('/unidirectional/ai-ml/configuration', payload);
      setConfiguration(Object.assign({}, response.data, { state: 'CONFIGURED' }));
      setDraft(configDraft(response.data.configuration));
      setMessage('Saved. Model readiness and evaluation remain based on actual training and promotion.');
      await load(true);
    } catch (error) {
      const detail = error && error.response && error.response.data && error.response.data.detail;
      if (Array.isArray(detail)) setErrors(detail.map((item) => ({ path: (item.loc || []).filter((part) => part !== 'body').join('.'), message: item.msg })));
      setMessage(errorText(error));
    } finally { setBusy(false); }
  }

  async function startAnomaly(event) {
    event.preventDefault();
    if (selectedCaptures.length < 3 || !baselineVersion.trim() || baselineNotes.trim().length < 20 || !baselineAttested) {
      setMessage('Choose at least three completed captures, enter the dataset version and provenance notes, then attest the reviewed baseline.');
      return;
    }
    setBusy(true);
    try {
      const result = await api.post('/unidirectional/ai-ml/training/anomaly', {
        capture_ids: selectedCaptures, dataset_version: baselineVersion.trim(),
        baseline_reviewed: true, baseline_description: baselineNotes.trim(),
      });
      setMessage('Training job ' + result.data.job_id + ' queued; no active model is replaced by this action.');
      await load(true);
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  }

  async function importLabels(event) {
    event.preventDefault();
    let parsed;
    try { parsed = JSON.parse(labelJson); } catch { setMessage('Label import must be valid JSON.'); return; }
    if (!labelsAttested || !labelSource.trim() || labelNotes.trim().length < 20) {
      setMessage('Provide independent label provenance and attest that labels are not detector or simulated output.');
      return;
    }
    setBusy(true);
    try {
      const result = await api.post('/unidirectional/ai-ml/datasets/labels', Object.assign({}, parsed, {
        label_source: labelSource.trim(), provenance_description: labelNotes.trim(), ground_truth_attested: true,
      }));
      setRegistrationVersion(String(parsed.dataset_version || ''));
      setMessage(valueText(result.data.records_added) + ' actual Feature 2 records imported.');
      await load(true);
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  }

  async function registerDataset(event) {
    event.preventDefault();
    if (!registrationVersion || registrationName.trim().length < 2 || registrationSource.trim().length < 3
        || registrationLicense.trim().length < 10 || !registrationAttested) {
      setMessage('Complete the dataset provenance and license fields, then attest the administrator review.');
      return;
    }
    if (sourceFileSha256.trim() && (!sourceFileName.trim() || !/^[a-f\d]{64}$/i.test(sourceFileSha256.trim()))) {
      setMessage('Provide a file name and a complete 64-character SHA-256 value, or leave both source-file hash fields empty.');
      return;
    }
    const sourceHashes = sourceFileSha256.trim()
      ? [{ file_name: sourceFileName.trim(), sha256: sourceFileSha256.trim().toLowerCase() }]
      : [];
    setBusy(true);
    try {
      const result = await api.post('/unidirectional/ai-ml/datasets/register', {
        dataset_version: registrationVersion,
        dataset_name: registrationName.trim(),
        original_source: registrationSource.trim(),
        data_format: 'FEATURE2_FLOW_JSON',
        license_provenance: registrationLicense.trim(),
        source_file_hashes: sourceHashes,
        provenance_attested: true,
      });
      setMessage('Dataset manifest saved. Dataset content SHA-256 was computed from persisted Feature 2 records; supplied original file hashes are marked unverified.');
      setRegistrationVersion('');
      setRegistrationName('');
      setRegistrationSource('');
      setRegistrationLicense('');
      setSourceFileName('');
      setSourceFileSha256('');
      setRegistrationAttested(false);
      await load(true);
      return result;
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  }

  async function startClassifier(event) {
    event.preventDefault();
    if (!datasetVersions.length || !modelVersion.trim()) { setMessage('Select labelled datasets and enter an explicit model version.'); return; }
    setBusy(true);
    try {
      const result = await api.post('/unidirectional/ai-ml/training/classifier', {
        dataset_versions: datasetVersions, model_version: modelVersion.trim(),
      });
      setMessage('Classifier training job ' + result.data.job_id + ' queued with capture-level splits.');
      await load(true);
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  }

  async function promote(modelId) {
    setBusy(true);
    try {
      await api.post('/unidirectional/ai-ml/models/' + encodeURIComponent(modelId) + '/promote', {});
      setMessage('Model promotion saved after artifact and validation checks.');
      await load(true);
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  }

  async function rollback(modelId) {
    setBusy(true);
    try {
      await api.post('/unidirectional/ai-ml/models/' + encodeURIComponent(modelId) + '/rollback', {});
      setMessage('Rollback activated the previously approved model after artifact and dataset verification.');
      await load(true);
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  }

  async function reject(modelId) {
    setBusy(true);
    try {
      await api.post('/unidirectional/ai-ml/models/' + encodeURIComponent(modelId) + '/reject', {
        reason: 'Administrator rejected the candidate after reviewing its provenance and independent evaluation.',
      });
      setMessage('Candidate rejection and administrator identity were recorded.');
      await load(true);
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  }

  async function loadLifecycle(modelId) {
    setBusy(true);
    try {
      const response = await api.get('/unidirectional/ai-ml/models/' + encodeURIComponent(modelId) + '/lifecycle');
      setLifecycle((current) => Object.assign({}, current, { [modelId]: response.data.items || [] }));
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  }

  async function cancel(jobId) {
    setBusy(true);
    try {
      const result = await api.post('/unidirectional/ai-ml/training/' + encodeURIComponent(jobId) + '/cancel', { reason: 'Administrator requested cancellation from the Feature 9 page.' });
      setMessage('Training job state: ' + result.data.status + '.');
      await load(true);
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  }

  async function analyze(event) {
    event.preventDefault();
    if (!historicalCapture) { setMessage('Select a completed capture first.'); return; }
    setBusy(true);
    try {
      const result = await api.post('/unidirectional/ai-ml/captures/' + encodeURIComponent(historicalCapture) + '/analyze', {});
      setMessage('Historical inference completed. Submitted ' + valueText(result.data.submitted) + ' actual Feature 2 records.');
      await load(true);
    } catch (error) { setMessage(errorText(error)); }
    finally { setBusy(false); }
  }

  return <AppShell>
    <main className="mx-auto max-w-7xl space-y-5 px-4 py-6 text-white sm:px-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="text-xs uppercase tracking-[0.25em] text-cyan/70">Feature 9</p>
          <h1 className="mt-2 flex items-center gap-3 font-display text-3xl"><BrainCircuit className="text-cyan" />Hybrid AI/ML Threat Detection Engine</h1>
          <p className="mt-2 max-w-3xl text-sm text-white/55">Versioned Feature 2 vectors feed explicitly trained models. Features 3–8 remain separate evidence and are correlated only with matching source, capture, flow, and time.</p>
        </div>
        <button onClick={() => load(false)} className="inline-flex items-center gap-2 rounded-lg border border-white/15 px-3 py-2 text-sm"><RefreshCw size={15} />Refresh</button>
      </header>
      <Message>{message}</Message>
      {loading && <p className="text-sm text-white/50">Loading actual service state…</p>}

      <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className={panel}><p className="text-xs text-white/45">Engine readiness</p><div className="mt-2"><Badge>{status?.readiness || 'LOADING'}</Badge></div><p className="mt-2 text-[10px] text-white/40">{status?.configuration_state || 'Configuration unavailable'}</p></div>
        <Metric label="Feature schema" value={status?.feature_schema_version} note={'Feature 2 input schema ' + valueText(status?.input_feature_schema_version)} />
        <Metric label="Active model versions" value={status?.active_model_count} />
        <Metric label="Inference queue depth" value={status?.streaming?.queue_depth} note={'Peak ' + valueText(status?.streaming?.queue_depth_peak) + ' · drops ' + valueText(status?.streaming?.queue_drops)} />
        <Metric label="Vectors processed" value={status?.streaming?.vectors_processed} />
        <Metric label="Max observed inference latency (ms)" value={status?.streaming?.inference_latency_max_ms} />
        <Metric label="Calibration" value={status?.score_semantics?.calibration_status} note="Raw scores are not probabilities." />
        <Metric label="Active source workers" value={status?.source_status?.active_worker_count} note={(status?.source_status?.active_sources || []).map((item) => item.source_type + ' · ' + item.source_run_id).join(', ') || 'None'} />
      </section>

      <section className={panel}>
        <div className="mb-3 flex items-center gap-2"><Activity size={17} className="text-cyan" /><h2 className="font-semibold">Model registry</h2></div>
        {!status?.enabled_active_models?.length && <p className="text-sm text-amber-100">MODEL_NOT_READY — no verified, approved model is currently eligible for inference.</p>}
        <div className="space-y-3">{models.map((model) => <article key={model.model_id} className="rounded-lg border border-white/10 bg-black/15 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div><p className="font-medium">{model.model_type} · {model.model_version}</p><p className="mt-1 break-all text-[10px] text-white/40">{model.model_id} · dataset {model.dataset_version} · schema {model.feature_schema_version}</p></div>
            <div className="flex flex-wrap items-center gap-2"><Badge>{model.validation_status || model.status}</Badge><Badge>{model.status}</Badge>{model.artifact_integrity && <Badge>{model.artifact_integrity.status}</Badge>}{admin && model.status === 'TRAINED_REVIEW' && model.promotion_validation?.valid && <button disabled={busy} onClick={() => promote(model.model_id)} className="rounded bg-cyan px-3 py-1.5 text-xs font-semibold text-slate-950">Promote</button>}{admin && model.status === 'SUPERSEDED' && <button disabled={busy || !model.promotion_validation?.valid || !model.artifact_integrity?.valid} onClick={() => rollback(model.model_id)} className="rounded border border-cyan/40 px-3 py-1.5 text-xs text-cyan">Rollback</button>}{admin && ['TRAINED_REVIEW', 'VALIDATION_INCOMPLETE'].includes(model.status) && <button disabled={busy} onClick={() => reject(model.model_id)} className="rounded border border-rose-400/30 px-3 py-1.5 text-xs text-rose-100">Reject</button>}{admin && <button disabled={busy} onClick={() => loadLifecycle(model.model_id)} className="rounded border border-white/15 px-3 py-1.5 text-xs text-white/70">Lifecycle</button>}</div>
          </div>
          <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            <Metric label="Training observations" value={model.training_data?.observations} />
            <Metric label="Capture groups" value={model.training_data?.capture_count} note="Group split; overlap false" />
            <Metric label="Artifact size (bytes)" value={model.artifact_size_bytes} />
            <Metric label="Artifact SHA-256" value={model.artifact_sha256} />
          </div>
          <p className="mt-2 break-all text-[10px] text-white/40">Dataset SHA-256: {model.dataset_sha256 || 'UNAVAILABLE'} · Preprocessing: {model.preprocessing_version || 'UNAVAILABLE'} · Approved by: {model.approved_by || 'UNAVAILABLE'}</p>
          {model.promotion_validation?.reason && <p className="mt-1 text-[10px] text-amber-100">Promotion blocked: {model.promotion_validation.reason}</p>}
          {lifecycle[model.model_id] && <details open className="mt-2 rounded border border-white/10 p-2"><summary className="cursor-pointer text-xs text-cyan">Persisted lifecycle decisions</summary><pre className="mt-2 max-h-56 overflow-auto whitespace-pre-wrap break-all text-[10px] text-white/60">{JSON.stringify(lifecycle[model.model_id], null, 2)}</pre></details>}
          {model.evaluation && <details className="mt-2 rounded border border-white/10 p-2"><summary className="cursor-pointer text-xs text-cyan">Actual evaluation data</summary><pre className="mt-2 max-h-72 overflow-auto whitespace-pre-wrap break-all text-[10px] text-white/60">{JSON.stringify(model.evaluation, null, 2)}</pre></details>}
          {model.feature_importance?.length > 0 && <details className="mt-2 rounded border border-white/10 p-2"><summary className="cursor-pointer text-xs text-cyan">Global feature importance</summary><p className="mt-1 text-[10px] text-white/40">{model.explanation_method}</p><pre className="mt-2 text-[10px] text-white/60">{JSON.stringify(model.feature_importance, null, 2)}</pre></details>}
        </article>)}</div>
      </section>

      <section className={panel}>
        <h2 className="font-semibold">Quality and drift observations</h2>
        <p className="mt-1 text-[10px] text-white/40">Summaries describe persisted inference only. No configured drift threshold or later ground-truth labels are available to claim verified drift or performance change.</p>
        <div className="mt-2 grid gap-2 sm:grid-cols-2 lg:grid-cols-4"><Metric label="Feature distribution" value={status?.quality_monitoring?.feature_distribution_status} /><Metric label="Prediction distribution" value={status?.quality_monitoring?.prediction_distribution_status} /><Metric label="Reliable performance feedback" value={status?.quality_monitoring?.measured_performance_status} /><Metric label="Persisted assessment sample" value={status?.quality_monitoring?.assessment_count} /></div>
        {status?.quality_monitoring?.models?.map((item) => <details key={item.model_id} className="mt-2 rounded border border-white/10 p-2"><summary className="cursor-pointer text-xs text-cyan">{item.model_version} · {item.assessment_count} persisted assessments</summary><pre className="mt-2 max-h-56 overflow-auto whitespace-pre-wrap break-all text-[10px] text-white/60">{JSON.stringify(item, null, 2)}</pre></details>)}
      </section>

      {admin && <section className={panel}>
        <div className="mb-3 flex items-center gap-2"><Save size={17} className="text-cyan" /><h2 className="font-semibold">Administrator-controlled configuration</h2><Badge>{configuration?.configuration_state || configuration?.state || 'UNCONFIGURED'}</Badge></div>
        <p className="mb-3 text-xs text-white/45">Saved version {configuration?.configuration_version ?? 'Unavailable'} · updated {configuration?.configuration_updated_at || 'Unavailable'}</p>
        {!configuration?.configuration && <p className="mb-3 text-xs text-amber-100">UNCONFIGURED — enter every required operational value; no thresholds or queue limits are prefilled.</p>}
        <form onSubmit={save} className="space-y-4">
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={Boolean(draft.inference_enabled)} onChange={(event) => setField('inference_enabled', event.target.checked)} />Enable inference after model promotion</label>
          <div className="grid gap-3 md:grid-cols-2">
            <label className="text-xs text-white/65">Enabled model types<input value={draft.enabled_model_types || ''} onChange={(event) => setField('enabled_model_types', event.target.value)} placeholder={MODEL_TYPES.join(', ')} className="mt-1 w-full rounded border border-white/15 bg-black/25 p-2 text-sm" /><small className="text-white/40">Allowed: {MODEL_TYPES.join(' · ')}</small>{errors.find((item) => item.path === 'enabled_model_types') && <small className="block text-rose-200">{errors.find((item) => item.path === 'enabled_model_types').message}</small>}</label>
            <label className="text-xs text-white/65">Enabled threat categories<input value={draft.enabled_threat_categories || ''} onChange={(event) => setField('enabled_threat_categories', event.target.value)} placeholder={CATEGORIES.join(', ')} className="mt-1 w-full rounded border border-white/15 bg-black/25 p-2 text-sm" /><small className="text-white/40">Allowed: {CATEGORIES.join(' · ')}</small></label>
            {FIELDS.map(([key, label, kind]) => {
              const fieldError = errors.find((item) => item.path === key);
              return <label key={key} className="text-xs text-white/65">{label}<input type="number" step={kind === 'int' ? '1' : 'any'} value={draft[key] ?? ''} onChange={(event) => setField(key, event.target.value)} className="mt-1 w-full rounded border border-white/15 bg-black/25 p-2 text-sm" /><small className={fieldError ? 'text-rose-200' : 'text-white/40'}>{fieldError ? fieldError.message : 'Required; administrator supplied'}</small></label>;
            })}
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2"><p className="text-[10px] text-white/40">Explicit save only. Source workers must stop before configuration can change.</p><button disabled={busy} className="inline-flex items-center gap-2 rounded bg-cyan px-4 py-2 text-sm font-semibold text-slate-950"><Save size={15} />Save configuration</button></div>
        </form>
      </section>}
      {!admin && <section className={panel}>
        <h2 className="font-semibold">Read-only Feature 9 configuration</h2>
        <p className="mt-1 text-xs text-white/45">{configuration?.configuration_reason || configuration?.state || 'Configuration status unavailable'} · saved version {configuration?.configuration_version ?? 'Unavailable'} · updated {configuration?.configuration_updated_at || 'Unavailable'}</p>
        {configuration?.errors?.length > 0 && <ul className="mt-2 list-disc pl-5 text-xs text-amber-100/70">{configuration.errors.map((error) => <li key={error}>{error}</li>)}</ul>}
        {configuration?.configuration && <pre className="mt-3 max-h-72 overflow-auto whitespace-pre-wrap break-all rounded border border-white/10 bg-black/20 p-3 text-[10px] text-white/60">{JSON.stringify(configuration.configuration, null, 2)}</pre>}
      </section>}

      {admin && <section className="grid gap-4 lg:grid-cols-2">
        <div className={panel}>
          <h2 className="font-semibold">Reviewed anomaly baseline</h2>
          <p className="mt-1 text-xs text-white/45">Select complete captures only. Baseline review is not evidence that all traffic is benign.</p>
          <form onSubmit={startAnomaly} className="mt-3 space-y-3">
            <input value={baselineVersion} onChange={(event) => setBaselineVersion(event.target.value)} placeholder="Dataset version" className="w-full rounded border border-white/15 bg-black/25 p-2 text-sm" />
            <textarea value={baselineNotes} onChange={(event) => setBaselineNotes(event.target.value)} placeholder="Describe capture provenance and why the baseline is appropriate (minimum 20 characters)." className="min-h-20 w-full rounded border border-white/15 bg-black/25 p-2 text-sm" />
            <label className="flex gap-2 text-xs text-white/60"><input type="checkbox" checked={baselineAttested} onChange={(event) => setBaselineAttested(event.target.checked)} />I reviewed the baseline and its provenance; this is not independently labelled benign traffic.</label>
            <div className="max-h-40 space-y-1 overflow-auto rounded border border-white/10 p-2">{captures.map((capture) => <label key={capture.capture_id} className="flex gap-2 text-xs text-white/60"><input type="checkbox" checked={selectedCaptures.includes(capture.capture_id)} onChange={(event) => setSelectedCaptures((items) => event.target.checked ? [...items, capture.capture_id] : items.filter((id) => id !== capture.capture_id))} />{capture.file_name} · {capture.capture_id} · {valueText(capture.flow_count)} flows</label>)}{!captures.length && <p className="text-xs text-white/40">No completed captures available.</p>}</div>
            <button disabled={busy} className="inline-flex items-center gap-2 rounded bg-cyan px-3 py-2 text-xs font-semibold text-slate-950"><Play size={14} />Start explicit Isolation Forest training</button>
          </form>
        </div>
        <div className={panel}>
          <h2 className="font-semibold">Independent labelled dataset</h2>
          <p className="mt-1 text-xs text-white/45">Rows must reference retained Feature 2 flows from completed captures. Detector outputs and simulated data are rejected.</p>
          <form onSubmit={importLabels} className="mt-3 space-y-2">
            <input value={labelSource} onChange={(event) => setLabelSource(event.target.value)} placeholder="Independent label source" className="w-full rounded border border-white/15 bg-black/25 p-2 text-sm" />
            <textarea value={labelNotes} onChange={(event) => setLabelNotes(event.target.value)} placeholder="Ground truth provenance (minimum 20 characters)." className="min-h-16 w-full rounded border border-white/15 bg-black/25 p-2 text-sm" />
            <label className="flex gap-2 text-xs text-white/60"><input type="checkbox" checked={labelsAttested} onChange={(event) => setLabelsAttested(event.target.checked)} />These labels are independently reviewed ground truth.</label>
            <textarea value={labelJson} onChange={(event) => setLabelJson(event.target.value)} placeholder={'{"dataset_version":"v1","captures":[{"capture_id":"...","flow_labels":{"actual-flow-id":"BENIGN"}}]}'} className="min-h-28 w-full rounded border border-white/15 bg-black/25 p-2 font-mono text-xs" />
            <button disabled={busy} className="inline-flex items-center gap-2 rounded border border-cyan/40 px-3 py-2 text-xs text-cyan"><Upload size={14} />Import actual labels</button>
          </form>
          {registrationVersion && <form onSubmit={registerDataset} className="mt-4 space-y-2 rounded-lg border border-cyan/20 bg-black/15 p-3">
            <h3 className="text-xs font-semibold text-cyan">Register dataset provenance · {registrationVersion}</h3>
            <input value={registrationName} onChange={(event) => setRegistrationName(event.target.value)} placeholder="Dataset name" className="w-full rounded border border-white/15 bg-black/25 p-2 text-xs" />
            <input value={registrationSource} onChange={(event) => setRegistrationSource(event.target.value)} placeholder="Original source and acquisition method" className="w-full rounded border border-white/15 bg-black/25 p-2 text-xs" />
            <textarea value={registrationLicense} onChange={(event) => setRegistrationLicense(event.target.value)} placeholder="License and provenance documentation" className="min-h-16 w-full rounded border border-white/15 bg-black/25 p-2 text-xs" />
            <p className="text-[10px] text-white/40">Original PCAP files are not retained by this ingestion path. Optional source-file hashes are administrator-attested and cannot be recomputed here. The service computes and verifies a separate SHA-256 over persisted Feature 2 vectors and labels.</p>
            <div className="grid gap-2 sm:grid-cols-2"><input value={sourceFileName} onChange={(event) => setSourceFileName(event.target.value)} placeholder="Optional original file name" className="rounded border border-white/15 bg-black/25 p-2 text-xs" /><input value={sourceFileSha256} onChange={(event) => setSourceFileSha256(event.target.value)} placeholder="Optional original SHA-256" className="rounded border border-white/15 bg-black/25 p-2 font-mono text-xs" /></div>
            <label className="flex gap-2 text-[10px] text-white/60"><input type="checkbox" checked={registrationAttested} onChange={(event) => setRegistrationAttested(event.target.checked)} />I reviewed dataset source, license/provenance, and the source-hash verification limitation.</label>
            <button disabled={busy || !registrationAttested} className="rounded bg-cyan px-3 py-2 text-xs font-semibold text-slate-950">Register validated dataset</button>
          </form>}
        </div>
      </section>}

      {admin && <section className="grid gap-4 lg:grid-cols-2">
        <div className={panel}>
          <h2 className="font-semibold">Capture-level supervised classifier</h2>
          {!datasets.length && <p className="mt-2 text-xs text-amber-100">DATASET_NOT_CONFIGURED — no labelled Feature 2 records stored.</p>}
          <div className="mt-2 space-y-2">{datasets.map((dataset) => { const supervised = Array.isArray(dataset.label_schema?.labels) && dataset.label_schema.labels.length > 0 && dataset.label_schema.ground_truth_available !== false; return <article key={dataset.dataset_version} className="rounded border border-white/10 p-2"><div className="flex gap-2 text-xs text-white/60">{dataset.registration_status === 'REGISTERED' && supervised && <input aria-label={'Select dataset ' + dataset.dataset_version} type="checkbox" checked={datasetVersions.includes(dataset.dataset_version)} disabled={dataset.validation_state !== 'VALIDATED'} onChange={(event) => setDatasetVersions((items) => event.target.checked ? [...items, dataset.dataset_version] : items.filter((version) => version !== dataset.dataset_version))} />}<span>{dataset.dataset_version} · {dataset.record_count} records · {dataset.capture_ids.length} captures · {dataset.registration_status || 'REGISTERED'}{dataset.registration_status === 'REGISTERED' && !supervised ? ' · unlabelled baseline' : ''}</span></div><p className="mt-1 break-all text-[10px] text-white/40">{dataset.validation_state} · {dataset.source_file_hash_status || 'UNAVAILABLE'} · data SHA-256 {dataset.dataset_sha256 || 'UNAVAILABLE'}</p>{dataset.registration_status === 'UNREGISTERED' && <p className="mt-1 text-[10px] text-amber-100">Register source and license provenance before training.</p>}</article>; })}</div>
          <form onSubmit={startClassifier} className="mt-3 space-y-2"><input value={modelVersion} onChange={(event) => setModelVersion(event.target.value)} placeholder="Administrator model version" className="w-full rounded border border-white/15 bg-black/25 p-2 text-sm" /><button disabled={busy || !datasets.length} className="inline-flex items-center gap-2 rounded bg-cyan px-3 py-2 text-xs font-semibold text-slate-950"><Play size={14} />Train Random Forest</button></form>
        </div>
        <div className={panel}>
          <h2 className="font-semibold">Training job history</h2>
          {!jobs.length && <p className="mt-2 text-xs text-white/45">No administrator training jobs recorded.</p>}
          <div className="mt-2 space-y-2">{jobs.map((job) => <article key={job.job_id} className="rounded border border-white/10 p-2 text-xs"><div className="flex justify-between gap-2"><span>{job.model_type} · {job.job_id}</span><Badge>{job.status}</Badge></div>{job.error && <p className="mt-1 text-rose-200">{job.error}</p>}{job.result && <pre className="mt-2 max-h-28 overflow-auto whitespace-pre-wrap text-[10px] text-white/45">{JSON.stringify(job.result, null, 2)}</pre>}{['QUEUED', 'RUNNING'].includes(job.status) && <button disabled={busy} onClick={() => cancel(job.job_id)} className="mt-2 rounded border border-rose-400/30 px-2 py-1 text-[10px] text-rose-100">Cancel job</button>}</article>)}</div>
        </div>
      </section>}

      <section className={panel}>
        <div className="flex items-center gap-2"><Database size={17} className="text-cyan" /><h2 className="font-semibold">Historical and incremental inference</h2></div>
        <p className="mt-1 text-xs text-white/45">PCAP replay and live inference attach only to explicit source runs. Historical processing is a separate explicit action.</p>
        <form onSubmit={analyze} className="mt-3 flex flex-wrap gap-2"><select value={historicalCapture} onChange={(event) => setHistoricalCapture(event.target.value)} className="min-w-64 rounded border border-white/15 bg-[#07101f] px-3 py-2 text-sm"><option value="">Select completed capture</option>{captures.map((capture) => <option key={capture.capture_id} value={capture.capture_id}>{capture.file_name} · {capture.capture_id}</option>)}</select><button disabled={busy} className="inline-flex items-center gap-2 rounded bg-cyan px-3 py-2 text-xs font-semibold text-slate-950"><Play size={14} />Run historical analysis</button></form>
        <h3 className="mt-4 text-sm font-medium">Recent assessments</h3>
        {!assessments.length && <p className="mt-2 text-xs text-white/45">WAITING_FOR_FEATURES / MODEL_NOT_READY — no persisted inference results.</p>}
        <div className="mt-2 space-y-2">{assessments.slice(0, 30).map((item) => <article key={item.assessment_id} className="rounded-lg border border-white/10 bg-black/15 p-3">
          <div className="flex flex-wrap justify-between gap-2"><span className="font-medium">{item.threat_class || item.predicted_class || 'No configured threshold met'}</span><Badge>{item.source_type}</Badge></div>
          <p className="mt-1 break-all text-[10px] text-white/40">Flow {item.flow_id} · capture {item.capture_id} · run {item.source_run_id} · model {item.model_id} {item.model_version}</p>
          <div className="mt-2 grid gap-2 sm:grid-cols-3"><Metric label={item.score_type} value={item.anomaly_score ?? item.raw_vote_fraction} /><Metric label="Calibrated confidence" value={item.confidence_score} note={item.confidence_status} /><Metric label="Inference latency (ms)" value={item.inference_latency_ms} /></div>
          {item.missing_feature_names?.length > 0 && <p className="mt-2 text-[10px] text-amber-100">Missing values retained: {item.missing_feature_names.join(', ')}</p>}
          {item.explanation?.length > 0 && <details className="mt-2 rounded border border-white/10 p-2"><summary className="cursor-pointer text-xs text-cyan">Explainability</summary><pre className="mt-2 text-[10px] text-white/60">{JSON.stringify(item.explanation, null, 2)}</pre><p className="mt-1 text-[10px] text-white/40">{item.explanation_limitation}</p></details>}
          {item.feature_importance?.length > 0 && <details className="mt-2 rounded border border-white/10 p-2"><summary className="cursor-pointer text-xs text-cyan">Global feature importance</summary><pre className="mt-2 text-[10px] text-white/60">{JSON.stringify(item.feature_importance, null, 2)}</pre><p className="mt-1 text-[10px] text-white/40">{item.explanation_limitation}</p></details>}
          {item.contributing_detector_evidence?.length > 0 && <details className="mt-2 rounded border border-white/10 p-2"><summary className="cursor-pointer text-xs text-cyan">Correlated Features 3–8 evidence</summary><pre className="mt-2 text-[10px] text-white/60">{JSON.stringify(item.contributing_detector_evidence, null, 2)}</pre></details>}
        </article>)}</div>
        <p className="mt-4 text-[10px] text-white/35">No training data, predictions, confidence probabilities, accuracy or severity are fabricated. Simulated Attack Simulator data is excluded.</p>
      </section>
    </main>
  </AppShell>;
}

