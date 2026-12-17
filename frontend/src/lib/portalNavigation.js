import {
  Activity, AlertTriangle, AudioLines, Beaker, BrainCircuit, Bug, Cable, ChartNoAxesCombined,
  ClipboardList, Database, FileClock, FileSearch, FileText, Gauge,
  Globe2, HardDrive, HeartPulse, LayoutDashboard, LockKeyhole, Map,
  Network, Radar, Radio, ScanLine, Search, Settings2, Shield, ShieldAlert,
  Siren, ScrollText, Terminal, Users, Waypoints, Wifi,
} from 'lucide-react';

const feature = (number, name) => `Feature ${number} · ${name}`;

export const ADMIN_NAV_GROUPS = [
  {
    id: 'admin-system',
    label: 'System Administration',
    items: [
      { to: '/admin/dashboard', label: 'Administrator Dashboard', icon: LayoutDashboard, search: 'control center readiness workers health' },
      { to: '/admin/users', label: 'User Management', icon: Users, search: 'accounts roles analysts' },
      { to: '/integrity-monitor', label: 'System Health', icon: HeartPulse, search: 'integrity status health checks' },
      { to: '/admin/audit-logs', label: 'Audit Logs', icon: ScrollText, search: 'activity history access' },
      { to: '/legacy-dashboard', label: 'Original SentinelAI Dashboard', icon: Shield, search: 'legacy alerts metrics original dashboard' },
    ],
  },
  {
    id: 'admin-network',
    label: 'Network Operations',
    items: [
      { to: '/admin/network-management', label: 'Capture Interfaces & Approval', icon: Wifi, search: 'live sensor interface allow list approve' },
      { to: '/unidirectional-defense', label: 'Live Capture & Replay Console', icon: Radio, search: 'capture replay live sensor' },
      { to: '/unidirectional-defense/traffic-ingestion', label: `${feature(1, 'Passive Traffic Ingestion')}`, icon: HardDrive, search: 'pcap pcapng upload ingestion history' },
      { to: '/unidirectional-defense/network-features', label: `${feature(2, 'Network Features & Protected CIDRs')}`, icon: Waypoints, search: 'flows extraction direction cidr configuration' },
      { to: '/unidirectional-defense/feature-demos', label: 'Feature Demonstration Center', icon: Beaker, search: 'isolated examples demonstrations all features' },
    ],
  },
  {
    id: 'admin-detection',
    label: 'Detection Configuration',
    items: [
      { to: '/admin/detection-management', label: 'Detection Configuration Hub', icon: Settings2, search: 'configure engines' },
      { to: '/unidirectional-defense/ddos-detection', label: `${feature(3, 'DDoS Detection')}`, icon: ShieldAlert, search: 'thresholds configuration alerts' },
      { to: '/unidirectional-defense/recon-detection', label: `${feature(4, 'Reconnaissance Detection')}`, icon: Radar, search: 'port scan host discovery thresholds' },
      { to: '/unidirectional-defense/botnet-detection', label: `${feature(5, 'Botnet C2 Detection')}`, icon: Network, search: 'beaconing command control' },
      { to: '/unidirectional-defense/dns-detection', label: `${feature(6, 'DGA / DNS Detection')}`, icon: Globe2, search: 'dns tunnelling domain generation' },
      { to: '/unidirectional-defense/encrypted-traffic', label: `${feature(7, 'Encrypted Traffic Analysis')}`, icon: LockKeyhole, search: 'tls quic metadata' },
      { to: '/unidirectional-defense/exfiltration-detection', label: `${feature(8, 'Data Exfiltration Detection')}`, icon: FileSearch, search: 'egress transfer' },
    ],
  },
  {
    id: 'admin-intelligence',
    label: 'Intelligence & AI',
    items: [
      { to: '/unidirectional-defense/ai-ml-engine', label: `${feature(9, 'Hybrid AI/ML Engine')}`, icon: BrainCircuit, search: 'models training assessment' },
      { to: '/admin/ai-ml-management', label: `${feature(9, 'Hybrid AI/ML Management')}`, icon: BrainCircuit, search: 'models training promotion' },
      { to: '/unidirectional-defense/threat-intelligence', label: `${feature(10, 'Threat Intelligence')}`, icon: Radar, search: 'ioc correlation' },
      { to: '/admin/threat-intelligence', label: `${feature(10, 'Threat Intelligence & IOC Governance')}`, icon: Radar, search: 'feed import approval correlation' },
    ],
  },
  {
    id: 'admin-incidents',
    label: 'Incident Operations',
    items: [
      { to: '/unidirectional-defense/incident-management', label: `${feature(11, 'Incident Management Results')}`, icon: ClipboardList, search: 'alerts cases evidence' },
      { to: '/admin/incident-management', label: `${feature(11, 'Incident Management')}`, icon: ClipboardList, search: 'assignment policy evidence investigation' },
      { to: '/incident-response', label: 'Legacy Incident Response', icon: Siren, search: 'response plan report' },
    ],
  },
  {
    id: 'admin-evaluation',
    label: 'System Evaluation',
    items: [
      { to: '/unidirectional-defense/performance-evaluation', label: `${feature(12, 'Performance Evaluation')}`, icon: Gauge, search: 'benchmark throughput results' },
      { to: '/admin/performance', label: `${feature(12, 'Performance Evaluation')}`, icon: Gauge, search: 'benchmark throughput' },
      { to: '/unidirectional-defense/one-way-safety', label: `${feature(13, 'One-Way Safety Verification')}`, icon: Cable, search: 'data diode verification results' },
      { to: '/admin/safety-verification', label: `${feature(13, 'One-Way Safety Verification')}`, icon: Cable, search: 'data diode verification' },
    ],
  },
  {
    id: 'admin-original-tools',
    label: 'Original SentinelAI Tools',
    items: [
      { to: '/analyst', label: 'AI Analyst & Code Security', icon: ScanLine, search: 'code analysis security scan' },
      { to: '/prompt-firewall', label: 'Prompt Firewall', icon: ShieldAlert, search: 'prompt security' },
      { to: '/vulnerability-intelligence', label: 'Vulnerability Intelligence', icon: Bug, search: 'cve analysis' },
      { to: '/live-attack-feed', label: 'Live Attack Feed', icon: Activity, search: 'threat feed alerts' },
      { to: '/attack-simulator', label: 'Attack Simulator · DEMO / SIMULATED', icon: AlertTriangle, search: 'simulation demo scenario' },
      { to: '/phishing-detector', label: 'Phishing Detector', icon: ShieldAlert, search: 'phishing analysis' },
      { to: '/log-analyzer', label: 'Log Analyzer', icon: FileClock, search: 'logs security analysis' },
      { to: '/malware-analyzer', label: 'Malware Analyzer', icon: Bug, search: 'malware file analysis' },
      { to: '/threat-map', label: 'Threat Map', icon: Map, search: 'geographic threat view' },
      { to: '/command-center', label: 'Command Center', icon: ChartNoAxesCombined, search: 'operations dashboard' },
      { to: '/new-ui', label: 'Alternate SentinelAI Interface', icon: LayoutDashboard, search: 'new ui legacy' },
      { to: '/voice-assistant', label: 'Voice Assistant', icon: AudioLines, search: 'voice copilot' },
      { to: '/soc-activity-feed', label: 'SOC Activity Feed', icon: FileText, search: 'activity events' },
      { to: '/lockdown-mode', label: 'Lockdown & Response Controls', icon: LockKeyhole, search: 'emergency response authorized' },
      { to: '/threat-prediction', label: 'Threat Prediction', icon: ChartNoAxesCombined, search: 'prediction' },
      { to: '/ai-recommendations', label: 'AI Recommendations', icon: BrainCircuit, search: 'recommendations' },
      { to: '/threat-intel', label: 'Threat Intelligence Lookup', icon: Database, search: 'indicator lookup' },
      { to: '/terminal-console', label: 'Terminal Console', icon: Terminal, search: 'administrative console' },
      { to: '/threat-hunter', label: 'Threat Hunter', icon: Search, search: 'hunt investigate' },
      { to: '/copilot', label: 'Security Copilot', icon: BrainCircuit, search: 'assistant' },
    ],
  },
];

export const ANALYST_NAV_GROUPS = [
  {
    id: 'analyst-overview',
    label: 'Overview',
    items: [
      { to: '/dashboard', label: 'SOC Dashboard', icon: LayoutDashboard, search: 'overview alerts incidents' },
      { to: '/analyst/live-monitoring', label: 'Live Monitoring', icon: Activity, search: 'sensor traffic status' },
      { to: '/integrity-monitor', label: 'System Monitoring Status', icon: HeartPulse, search: 'health integrity' },
      { to: '/soc-activity-feed', label: 'SOC Activity Feed', icon: FileText, search: 'events activity' },
      { to: '/legacy-dashboard', label: 'Original SentinelAI Dashboard', icon: Shield, search: 'legacy dashboard original' },
    ],
  },
  {
    id: 'analyst-network',
    label: 'Network Security',
    items: [
      { to: '/unidirectional-defense/traffic-ingestion', label: `${feature(1, 'Passive Traffic Ingestion')}`, icon: HardDrive, search: 'pcap pcapng capture history' },
      { to: '/unidirectional-defense/network-features', label: `${feature(2, 'Network Feature Extraction & Protected CIDRs')}`, icon: Waypoints, search: 'flows features direction cidr totals' },
      { to: '/analyst/network-analysis', label: 'Network Analysis Workspace', icon: Network, search: 'flows features direction' },
      { to: '/unidirectional-defense/feature-demos', label: 'Feature Demonstration Center', icon: Beaker, search: 'isolated examples demonstrations all features' },
      { to: '/unidirectional-defense/ddos-detection', label: `${feature(3, 'DDoS Detection')}`, icon: ShieldAlert, search: 'alerts evidence' },
      { to: '/unidirectional-defense/recon-detection', label: `${feature(4, 'Reconnaissance Detection')}`, icon: Radar, search: 'scan' },
      { to: '/unidirectional-defense/botnet-detection', label: `${feature(5, 'Botnet C2 Detection')}`, icon: Network, search: 'beaconing' },
      { to: '/unidirectional-defense/dns-detection', label: `${feature(6, 'DGA / DNS Detection')}`, icon: Globe2, search: 'tunnelling' },
      { to: '/unidirectional-defense/encrypted-traffic', label: `${feature(7, 'Encrypted Traffic Analysis')}`, icon: LockKeyhole, search: 'tls quic' },
      { to: '/unidirectional-defense/exfiltration-detection', label: `${feature(8, 'Data Exfiltration Detection')}`, icon: FileSearch, search: 'transfer' },
    ],
  },
  {
    id: 'analyst-investigation',
    label: 'Threat Investigation',
    items: [
      { to: '/analyst/security-alerts', label: 'Security Alerts', icon: ShieldAlert, search: 'triage' },
      { to: '/unidirectional-defense/ai-ml-engine', label: `${feature(9, 'Hybrid AI/ML Results')}`, icon: BrainCircuit, search: 'model assessment' },
      { to: '/unidirectional-defense/threat-intelligence', label: `${feature(10, 'Threat Intelligence Results')}`, icon: Radar, search: 'ioc correlation' },
      { to: '/unidirectional-defense/incident-management', label: `${feature(11, 'Incident Management')}`, icon: ClipboardList, search: 'case evidence' },
      { to: '/analyst/incidents', label: `${feature(11, 'Incident Management')}`, icon: ClipboardList, search: 'incident queue' },
      { to: '/analyst/investigation', label: 'Incident Investigation & Evidence', icon: FileSearch, search: 'evidence audit history' },
      { to: '/incident-response', label: 'Incident Response', icon: Siren, search: 'response reports' },
      { to: '/threat-hunter', label: 'Threat Hunter', icon: Search, search: 'hunt' },
      { to: '/threat-intel', label: 'Threat Intelligence Lookup', icon: Database, search: 'indicator' },
      { to: '/vulnerability-intelligence', label: 'Vulnerability Intelligence', icon: Bug, search: 'cve' },
      { to: '/live-attack-feed', label: 'Live Attack Feed', icon: Activity, search: 'threat events' },
      { to: '/threat-map', label: 'Threat Map', icon: Map, search: 'geographic' },
      { to: '/command-center', label: 'Command Center · Monitoring', icon: ChartNoAxesCombined, search: 'operations overview status' },
      { to: '/threat-prediction', label: 'Threat Prediction', icon: ChartNoAxesCombined, search: 'prediction' },
      { to: '/ai-recommendations', label: 'AI Recommendations', icon: BrainCircuit, search: 'recommendations' },
    ],
  },
  {
    id: 'analyst-tools',
    label: 'Existing Security Tools',
    items: [
      { to: '/analyst', label: 'AI Analyst & Code Security', icon: ScanLine, search: 'security scanning code' },
      { to: '/prompt-firewall', label: 'Prompt Firewall', icon: ShieldAlert, search: 'prompt security' },
      { to: '/phishing-detector', label: 'Phishing Detector', icon: ShieldAlert, search: 'phishing analysis' },
      { to: '/malware-analyzer', label: 'Malware Analyzer', icon: Bug, search: 'malware analysis' },
      { to: '/log-analyzer', label: 'Log Analyzer', icon: FileClock, search: 'logs' },
      { to: '/new-ui', label: 'Alternate SentinelAI Interface', icon: LayoutDashboard, search: 'new ui' },
      { to: '/voice-assistant', label: 'Voice Assistant', icon: AudioLines, search: 'voice' },
      { to: '/copilot', label: 'Security Copilot', icon: BrainCircuit, search: 'assistant' },
    ],
  },
  {
    id: 'analyst-reports',
    label: 'Reports & Verification',
    items: [
      { to: '/analyst/reports', label: 'Performance Reports', icon: Gauge, search: 'benchmark report' },
      { to: '/unidirectional-defense/performance-evaluation', label: `${feature(12, 'Performance Evaluation Results')}`, icon: ChartNoAxesCombined, search: 'evaluation history' },
      { to: '/unidirectional-defense/one-way-safety', label: `${feature(13, 'One-Way Safety Verification Results')}`, icon: Cable, search: 'verification history' },
    ],
  },
];

export function getPortalBreadcrumbs(role, pathname) {
  const groups = role === 'admin' ? ADMIN_NAV_GROUPS : ANALYST_NAV_GROUPS;
  const candidates = groups.flatMap((group) => group.items.map((item) => ({ group, item })));
  const match = candidates
    .filter(({ item }) => pathname === item.to || pathname.startsWith(`${item.to}/`))
    .sort((left, right) => right.item.to.length - left.item.to.length)[0];
  const home = role === 'admin' ? '/admin/dashboard' : '/dashboard';
  const homeLabel = role === 'admin' ? 'Administrator Portal' : 'Analyst Portal';
  if (!match) return [{ label: homeLabel, to: home }];
  return [
    { label: homeLabel, to: home },
    { label: match.group.label },
    { label: match.item.label },
  ];
}
