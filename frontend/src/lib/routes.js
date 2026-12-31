export const ROUTES = Object.freeze({
  home: '/',
  dashboard: '/dashboard',
  adminDashboard: '/admin/dashboard',
  adminAiMl: '/admin/ai-ml-management',
  adminThreatIntelligence: '/admin/threat-intelligence',
  adminIncidentManagement: '/admin/incident-management',
  adminPerformance: '/admin/performance',
  adminSafetyVerification: '/admin/safety-verification',
  analystDetectionManagement: '/analyst/detection-management',
  unidirectionalConsole: '/unidirectional-defense',
  feature1: '/unidirectional-defense/traffic-ingestion',
  feature2: '/unidirectional-defense/network-features',
  feature3: '/unidirectional-defense/ddos-detection',
  feature4: '/unidirectional-defense/recon-detection',
  feature5: '/unidirectional-defense/botnet-detection',
  feature6: '/unidirectional-defense/dns-detection',
  feature7: '/unidirectional-defense/encrypted-traffic',
  feature8: '/unidirectional-defense/exfiltration-detection',
  feature9: '/unidirectional-defense/ai-ml-engine',
  feature10: '/unidirectional-defense/threat-intelligence',
  feature11: '/unidirectional-defense/incident-management',
  feature12: '/unidirectional-defense/performance-evaluation',
  feature13: '/unidirectional-defense/one-way-safety',
  featureDemos: '/unidirectional-defense/feature-demos',
});

export const FEATURE_ROUTES = Object.freeze([
  { feature: 1, label: 'Traffic Ingestion', path: ROUTES.feature1 },
  { feature: 2, label: 'Network Feature Extraction', path: ROUTES.feature2 },
  { feature: 3, label: 'DDoS Detection', path: ROUTES.feature3 },
  { feature: 4, label: 'Reconnaissance', path: ROUTES.feature4 },
  { feature: 5, label: 'Botnet C2', path: ROUTES.feature5 },
  { feature: 6, label: 'DGA and DNS Tunnelling', path: ROUTES.feature6 },
  { feature: 7, label: 'Encrypted Traffic Analysis', path: ROUTES.feature7 },
  { feature: 8, label: 'Data Exfiltration', path: ROUTES.feature8 },
  { feature: 9, label: 'Hybrid AI/ML Engine', path: ROUTES.feature9 },
  { feature: 10, label: 'Threat Intelligence', path: ROUTES.feature10 },
  { feature: 11, label: 'Incident Management', path: ROUTES.feature11 },
  { feature: 12, label: 'Performance Evaluation', path: ROUTES.feature12 },
  { feature: 13, label: 'One-Way Safety', path: ROUTES.feature13 },
]);

export const MODULE_ROUTES = Object.freeze({
  vulnerability_intelligence: '/vulnerability-intelligence',
  ai_analyst: '/analyst',
  prompt_firewall: '/prompt-firewall',
  threat_hunter: '/threat-hunter',
  attack_simulator: '/attack-simulator',
  phishing_detector: '/phishing-detector',
  log_analyzer: '/log-analyzer',
  malware_analyzer: '/malware-analyzer',
  threat_map: '/threat-map',
  command_center: '/command-center',
  lockdown_mode: '/lockdown-mode',
  voice_assistant: '/voice-assistant',
  incident_response: '/incident-response',
  ai_copilot: '/copilot',
  threat_intel: '/threat-intel',
});

export function moduleRouteFor(moduleId, dashboardPath) {
  if (moduleId === 'reporting') return dashboardPath;
  return MODULE_ROUTES[moduleId] || null;
}
