import { api } from './api';

export const DETECTION_SOURCES = [
  { key: 'ddos', label: 'DDoS', path: '/unidirectional/ddos/history' },
  { key: 'recon', label: 'Reconnaissance', path: '/unidirectional/recon/history' },
  { key: 'botnet', label: 'Botnet C2', path: '/unidirectional/botnet/history' },
  { key: 'dns', label: 'DNS / DGA', path: '/unidirectional/dns/history' },
  { key: 'encrypted', label: 'Encrypted Traffic', path: '/unidirectional/encrypted/history' },
  { key: 'exfiltration', label: 'Exfiltration', path: '/unidirectional/exfiltration/history' },
  { key: 'ai_ml', label: 'AI/ML Assessments', path: '/unidirectional/ai-ml/assessments' },
  { key: 'threat_intel', label: 'Threat Intelligence Correlations', path: '/unidirectional/threat-intelligence/correlations' },
];

export function extractItems(data) {
  if (Array.isArray(data)) return data;
  for (const key of ['items', 'alerts', 'assessments', 'correlations', 'history']) {
    if (Array.isArray(data?.[key])) return data[key];
  }
  return [];
}

function isSimulated(item) {
  const source = String(item?.source_type || item?.source_provenance || '').toUpperCase();
  return item?.simulated === true || source.includes('DEMO') || source.includes('SIMULAT');
}

export function normalizeDetectionEvent(item, source) {
  const evidence = item?.evidence || item?.supporting_evidence || item?.features || null;
  return {
    ...item,
    dashboard_id: String(item?.alert_id || item?.assessment_id || item?.correlation_id || item?.record_id || item?.id || `${source.key}-${item?.created_at || item?.timestamp || JSON.stringify(item)}`),
    dashboard_source: source.label,
    dashboard_path: source.path,
    dashboard_category: item?.detection_category || item?.threat_class || item?.category || item?.model_type || item?.match_status || source.label,
    dashboard_severity: String(item?.severity || item?.risk_level || 'UNAVAILABLE').toUpperCase(),
    dashboard_time: item?.timestamp || item?.observed_at || item?.created_at || item?.detected_at || null,
    dashboard_flow: item?.flow_id || item?.flow_ids?.join(', ') || item?.flow_references?.join(', ') || null,
    dashboard_source_ip: item?.source_ip || item?.src_ip || null,
    dashboard_destination_ip: item?.destination_ip || item?.dst_ip || null,
    dashboard_capture: item?.capture_id || null,
    dashboard_evidence: evidence,
  };
}

export async function loadDetectionEvents(limit = 50) {
  const responses = await Promise.all(DETECTION_SOURCES.map(async (source) => {
    try {
      const { data } = await api.get(source.path, { params: { limit, offset: 0 } });
      return { source, available: true, items: extractItems(data).filter((item) => !isSimulated(item)).map((item) => normalizeDetectionEvent(item, source)) };
    } catch (error) {
      return { source, available: false, error: error?.response?.status || 'unavailable', items: [] };
    }
  }));
  const items = responses.flatMap((response) => response.items)
    .sort((a, b) => (Date.parse(b.dashboard_time || '') || 0) - (Date.parse(a.dashboard_time || '') || 0));
  return { items, sources: responses, allAvailable: responses.every((item) => item.available), availableCount: responses.filter((item) => item.available).length };
}

export function valueOrUnavailable(value) {
  return value === null || value === undefined || value === '' ? 'UNAVAILABLE' : value;
}

export function formatCount(value) {
  if (value === null || value === undefined || !Number.isFinite(Number(value))) return 'UNAVAILABLE';
  return Number(value).toLocaleString();
}

export function formatBytes(value) {
  if (value === null || value === undefined || !Number.isFinite(Number(value))) return 'UNAVAILABLE';
  const bytes = Number(value);
  if (bytes < 1024) return `${bytes.toLocaleString()} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let amount = bytes;
  let index = -1;
  do { amount /= 1024; index += 1; } while (amount >= 1024 && index < units.length - 1);
  return `${amount.toFixed(amount >= 10 ? 1 : 2)} ${units[index]}`;
}
