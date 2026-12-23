import {
  Activity, AlertTriangle, AudioLines, Beaker, BrainCircuit, Bug, Cable, ChartNoAxesCombined,
  ClipboardList, Database, FileClock, FileSearch, FileText, Gauge,
  Globe2, HardDrive, HeartPulse, LayoutDashboard, LockKeyhole, Map,
  Network, Radar, Radio, ScanLine, Search, Settings2, Shield, ShieldAlert,
  Siren, ScrollText, Terminal, Users, Waypoints, Wifi,
} from 'lucide-react';
import { ROUTES } from './routes';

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
      { to: ROUTES.unidirectionalConsole, label: 'Live Capture & Replay Console', icon: Radio, search: 'capture replay live sensor' },
      { to: ROUTES.feature1, label: `${feature(1, 'Passive Traffic Ingestion')}`, icon: HardDrive, search: 'pcap pcapng upload ingestion history' },
      { to: ROUTES.feature2, label: `${feature(2, 'Network Features & Protected CIDRs')}`, icon: Waypoints, search: 'flows extraction direction cidr configuration' },
      { to: ROUTES.featureDemos, label: 'Feature Demonstration Center', icon: Beaker, search: 'isolated examples demonstrations all features' },
    ],
  },
  {
    id: 'admin-detection',
    label: 'Detection Configuration',
    items: [
      { to: '/admin/detection-management', label: 'Detection Configuration Hub', icon: Settings2, search: 'configure engines' },
      { to: ROUTES.feature3, label: `${feature(3, 'DDoS Detection')}`, icon: ShieldAlert, search: 'thresholds configuration alerts' },
      { to: ROUTES.feature4, label: `${feature(4, 'Reconnaissance Detection')}`, icon: Radar, search: 'port scan host discovery thresholds' },
      { to: ROUTES.feature5, label: `${feature(5, 'Botnet C2 Detection')}`, icon: Network, search: 'beaconing command control' },
      { to: ROUTES.feature6, label: `${feature(6, 'DGA / DNS Detection')}`, icon: Globe2, search: 'dns tunnelling domain generation' },
      { to: ROUTES.feature7, label: `${feature(7, 'Encrypted Traffic Analysis')}`, icon: LockKeyhole, search: 'tls quic metadata' },
      { to: ROUTES.feature8, label: `${feature(8, 'Data Exfiltration Detection')}`, icon: FileSearch, search: 'egress transfer' },
    ],
  },
  {
    id: 'admin-intelligence',
    label: 'Intelligence & AI',
    items: [
      { to: ROUTES.feature9, label: `${feature(9, 'Hybrid AI/ML Engine')}`, icon: BrainCircuit, search: 'models training assessment' },
      { to: ROUTES.adminAiMl, label: `${feature(9, 'Hybrid AI/ML Management')}`, icon: BrainCircuit, search: 'models training promotion' },
      { to: ROUTES.feature10, label: `${feature(10, 'Threat Intelligence')}`, icon: Radar, search: 'ioc correlation' },
      { to: ROUTES.adminThreatIntelligence, label: `${feature(10, 'Threat Intelligence & IOC Governance')}`, icon: Radar, search: 'feed import approval correlation' },
    ],
  },
  {
    id: 'admin-incidents',
    label: 'Incident Operations',
    items: [
      { to: ROUTES.feature11, label: `${feature(11, 'Incident Management Results')}`, icon: ClipboardList, search: 'alerts cases evidence' },
      { to: ROUTES.adminIncidentManagement, label: `${feature(11, 'Incident Management')}`, icon: ClipboardList, search: 'assignment policy evidence investigation' },
      { to: '/incident-response', label: 'Legacy Incident Response', icon: Siren, search: 'response plan report' },
    ],
  },
  {
    id: 'admin-evaluation',
    label: 'System Evaluation',
    items: [
      { to: ROUTES.feature12, label: `${feature(12, 'Performance Evaluation')}`, icon: Gauge, search: 'benchmark throughput results' },
      { to: ROUTES.adminPerformance, label: `${feature(12, 'Performance Evaluation')}`, icon: Gauge, search: 'benchmark throughput' },
      { to: ROUTES.feature13, label: `${feature(13, 'One-Way Safety Verification')}`, icon: Cable, search: 'data diode verification results' },
      { to: ROUTES.adminSafetyVerification, label: `${feature(13, 'One-Way Safety Verification')}`, icon: Cable, search: 'data diode verification' },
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
      { to: ROUTES.feature1, label: `${feature(1, 'Passive Traffic Ingestion')}`, icon: HardDrive, search: 'pcap pcapng capture history' },
      { to: ROUTES.feature2, label: `${feature(2, 'Network Feature Extraction & Protected CIDRs')}`, icon: Waypoints, search: 'flows features direction cidr totals' },
      { to: '/analyst/network-analysis', label: 'Network Analysis Workspace', icon: Network, search: 'flows features direction' },
      { to: ROUTES.featureDemos, label: 'Feature Demonstration Center', icon: Beaker, search: 'isolated examples demonstrations all features' },
      { to: ROUTES.feature3, label: `${feature(3, 'DDoS Detection')}`, icon: ShieldAlert, search: 'alerts evidence' },
      { to: ROUTES.feature4, label: `${feature(4, 'Reconnaissance Detection')}`, icon: Radar, search: 'scan' },
      { to: ROUTES.feature5, label: `${feature(5, 'Botnet C2 Detection')}`, icon: Network, search: 'beaconing' },
      { to: ROUTES.feature6, label: `${feature(6, 'DGA / DNS Detection')}`, icon: Globe2, search: 'tunnelling' },
      { to: ROUTES.feature7, label: `${feature(7, 'Encrypted Traffic Analysis')}`, icon: LockKeyhole, search: 'tls quic' },
      { to: ROUTES.feature8, label: `${feature(8, 'Data Exfiltration Detection')}`, icon: FileSearch, search: 'transfer' },
    ],
  },
  {
    id: 'analyst-investigation',
    label: 'Threat Investigation',
    items: [
      { to: '/analyst/security-alerts', label: 'Security Alerts', icon: ShieldAlert, search: 'triage' },
      { to: ROUTES.feature9, label: `${feature(9, 'Hybrid AI/ML Results')}`, icon: BrainCircuit, search: 'model assessment' },
      { to: ROUTES.feature10, label: `${feature(10, 'Threat Intelligence Results')}`, icon: Radar, search: 'ioc correlation' },
      { to: ROUTES.feature11, label: `${feature(11, 'Incident Management')}`, icon: ClipboardList, search: 'case evidence' },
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
      { to: ROUTES.feature12, label: `${feature(12, 'Performance Evaluation Results')}`, icon: ChartNoAxesCombined, search: 'evaluation history' },
      { to: ROUTES.feature13, label: `${feature(13, 'One-Way Safety Verification Results')}`, icon: Cable, search: 'verification history' },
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
