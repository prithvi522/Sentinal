import { lazy, Suspense } from 'react';
import { Navigate } from 'react-router-dom';
import { createBrowserRouter, RouterProvider, useRouteError } from 'react-router-dom';
import { AuthProvider } from './context/AuthContext';
import ProtectedRoute from './components/ProtectedRoute';

const Login = lazy(() => import('./pages/Login'));
const Dashboard = lazy(() => import('./pages/Dashboard'));
const PortalLanding = lazy(() => import('./pages/PortalLanding'));
const Register = lazy(() => import('./pages/Register'));
const AnalystLiveMonitoring = lazy(() => import('./pages/AnalystLiveMonitoring'));
const AnalystSecurityAlerts = lazy(() => import('./pages/AnalystSecurityAlerts'));
const AdminNetworkManagement = lazy(() => import('./pages/AdminNetworkManagement'));
const DetectionManagementHub = lazy(() => import('./pages/DetectionManagementHub'));
const AdminUsers = lazy(() => import('./pages/AdminUsers'));
const AdminAuditLogs = lazy(() => import('./pages/AdminAuditLogs'));
const Analyst = lazy(() => import('./pages/Analyst'));
const PromptFirewall = lazy(() => import('./pages/PromptFirewall'));
const ThreatHunter = lazy(() => import('./pages/ThreatHunter'));
const IncidentResponse = lazy(() => import('./pages/IncidentResponse'));
const Copilot = lazy(() => import('./pages/Copilot'));
const VulnerabilityIntelligence = lazy(() => import('./pages/VulnerabilityIntelligence'));
const ThreatIntel = lazy(() => import('./pages/ThreatIntel'));
const LiveAttackFeed = lazy(() => import('./pages/LiveAttackFeed'));
const TerminalConsole = lazy(() => import('./pages/TerminalConsole'));
const AttackSimulator = lazy(() => import('./pages/AttackSimulator'));
const PhishingDetector = lazy(() => import('./pages/PhishingDetector'));
const LogAnalyzer = lazy(() => import('./pages/LogAnalyzer'));
const MalwareAnalyzer = lazy(() => import('./pages/MalwareAnalyzer'));
const ThreatMap = lazy(() => import('./pages/ThreatMap'));
const CommandCenter = lazy(() => import('./pages/CommandCenter'));
const VoiceAssistant = lazy(() => import('./pages/VoiceAssistant'));
const SocActivityFeed = lazy(() => import('./pages/SocActivityFeed'));
const IntegrityMonitor = lazy(() => import('./pages/IntegrityMonitor'));
const LockdownMode = lazy(() => import('./pages/LockdownMode'));
const ThreatPrediction = lazy(() => import('./pages/ThreatPrediction'));
const AIRecommendations = lazy(() => import('./pages/AIRecommendations'));
const NewUI = lazy(() => import('./pages/NewUI'));
const UnidirectionalTraffic = lazy(() => import('./pages/UnidirectionalTraffic'));
const TrafficIngestion = lazy(() => import('./pages/TrafficIngestion'));
const NetworkFeatures = lazy(() => import('./pages/NetworkFeatures'));
const DdosDetection = lazy(() => import('./pages/DdosDetection'));
const ReconDetection = lazy(() => import('./pages/ReconDetection'));
const BotnetDetection = lazy(() => import('./pages/BotnetDetection'));
const DnsDetection = lazy(() => import('./pages/DnsDetection'));
const EncryptedTraffic = lazy(() => import('./pages/EncryptedTraffic'));
const ExfiltrationDetection = lazy(() => import('./pages/ExfiltrationDetection'));
const AiMlEngine = lazy(() => import('./pages/AiMlEngine'));
const SihThreatIntelligence = lazy(() => import('./pages/SihThreatIntelligence'));
const IncidentManagement = lazy(() => import('./pages/IncidentManagement'));
const PerformanceEvaluation = lazy(() => import('./pages/PerformanceEvaluation'));
const OneWaySafety = lazy(() => import('./pages/OneWaySafety'));
const FeatureDemos = lazy(() => import('./pages/FeatureDemos'));

function RouteFallback() {
  return (
    <div className="min-h-screen flex items-center justify-center bg-[#040814] text-white/70">
      Loading SentinelAI OS...
    </div>
  );
}

function RouteError() {
  const error = useRouteError();
  return (
    <div className="min-h-screen bg-[#040814] p-6 text-white">
      <div className="mx-auto mt-20 max-w-2xl rounded-xl border border-rose-500/30 bg-rose-500/10 p-6">
        <p className="text-xs uppercase tracking-[0.25em] text-rose-200/70">Application error</p>
        <h1 className="mt-2 font-display text-3xl text-rose-100">This view hit an unexpected payload.</h1>
        <p className="mt-3 whitespace-pre-wrap text-sm text-white/70">{error?.message || 'Refresh the page and try the action again.'}</p>
        <button onClick={() => window.location.reload()} className="mt-5 rounded-lg bg-cyan px-4 py-2 font-semibold text-black">
          Refresh
        </button>
      </div>
    </div>
  );
}

export default function App() {
  const router = createBrowserRouter(
    [
      { path: '/', element: <PortalLanding />, errorElement: <RouteError /> },
      { path: '/admin/login', element: <Login portal="admin" />, errorElement: <RouteError /> },
      { path: '/analyst/login', element: <Login portal="analyst" />, errorElement: <RouteError /> },
      { path: '/login', element: <Navigate to="/analyst/login" replace />, errorElement: <RouteError /> },
      { path: '/register', element: <Register />, errorElement: <RouteError /> },
      { path: '/admin/dashboard', element: <ProtectedRoute requiredRole="admin"><Dashboard /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/dashboard', element: <ProtectedRoute requiredRole="analyst"><Dashboard /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/legacy-dashboard', element: <ProtectedRoute><Dashboard /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/admin/users', element: <ProtectedRoute requiredRole="admin"><AdminUsers /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/admin/network-management', element: <ProtectedRoute requiredRole="admin"><AdminNetworkManagement /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/admin/detection-management', element: <ProtectedRoute requiredRole="admin"><DetectionManagementHub /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/admin/ai-ml-management', element: <ProtectedRoute requiredRole="admin"><AiMlEngine /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/admin/threat-intelligence', element: <ProtectedRoute requiredRole="admin"><SihThreatIntelligence /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/admin/incident-management', element: <ProtectedRoute requiredRole="admin"><IncidentManagement /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/admin/performance', element: <ProtectedRoute requiredRole="admin"><PerformanceEvaluation /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/admin/safety-verification', element: <ProtectedRoute requiredRole="admin"><OneWaySafety /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/admin/audit-logs', element: <ProtectedRoute requiredRole="admin"><AdminAuditLogs /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/analyst/live-monitoring', element: <ProtectedRoute requiredRole="analyst"><AnalystLiveMonitoring /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/analyst/security-alerts', element: <ProtectedRoute requiredRole="analyst"><AnalystSecurityAlerts /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/analyst/network-analysis', element: <ProtectedRoute requiredRole="analyst"><NetworkFeatures /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/analyst/incidents', element: <ProtectedRoute requiredRole="analyst"><IncidentManagement /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/analyst/investigation', element: <ProtectedRoute requiredRole="analyst"><IncidentManagement /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/analyst/reports', element: <ProtectedRoute requiredRole="analyst"><PerformanceEvaluation /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/analyst', element: <ProtectedRoute><Analyst /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/prompt-firewall', element: <ProtectedRoute><PromptFirewall /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/vulnerability-intelligence', element: <ProtectedRoute><VulnerabilityIntelligence /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/live-attack-feed', element: <ProtectedRoute><LiveAttackFeed /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/attack-simulator', element: <ProtectedRoute requiredRole="admin"><AttackSimulator /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/phishing-detector', element: <ProtectedRoute><PhishingDetector /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/log-analyzer', element: <ProtectedRoute><LogAnalyzer /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/malware-analyzer', element: <ProtectedRoute><MalwareAnalyzer /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/threat-map', element: <ProtectedRoute><ThreatMap /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/command-center', element: <ProtectedRoute><CommandCenter /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/new-ui', element: <ProtectedRoute><NewUI /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/unidirectional', element: <ProtectedRoute requiredRole="admin"><UnidirectionalTraffic /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/unidirectional-defense', element: <ProtectedRoute requiredRole="admin"><UnidirectionalTraffic /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/unidirectional-defense/traffic-ingestion', element: <ProtectedRoute><TrafficIngestion /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/unidirectional-defense/network-features', element: <ProtectedRoute><NetworkFeatures /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/unidirectional-defense/ddos-detection', element: <ProtectedRoute><DdosDetection /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/unidirectional-defense/recon-detection', element: <ProtectedRoute><ReconDetection /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/unidirectional-defense/botnet-detection', element: <ProtectedRoute><BotnetDetection /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/unidirectional-defense/dns-detection', element: <ProtectedRoute><DnsDetection /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/unidirectional-defense/encrypted-traffic', element: <ProtectedRoute><EncryptedTraffic /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/unidirectional-defense/exfiltration-detection', element: <ProtectedRoute><ExfiltrationDetection /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/unidirectional-defense/ai-ml-engine', element: <ProtectedRoute><AiMlEngine /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/unidirectional-defense/threat-intelligence', element: <ProtectedRoute><SihThreatIntelligence /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/unidirectional-defense/incident-management', element: <ProtectedRoute><IncidentManagement /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/unidirectional-defense/performance-evaluation', element: <ProtectedRoute><PerformanceEvaluation /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/unidirectional-defense/one-way-safety', element: <ProtectedRoute><OneWaySafety /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/unidirectional-defense/feature-demos', element: <ProtectedRoute><FeatureDemos /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/voice-assistant', element: <ProtectedRoute><VoiceAssistant /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/soc-activity-feed', element: <ProtectedRoute><SocActivityFeed /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/integrity-monitor', element: <ProtectedRoute><IntegrityMonitor /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/lockdown-mode', element: <ProtectedRoute requiredRole="admin"><LockdownMode /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/threat-prediction', element: <ProtectedRoute><ThreatPrediction /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/ai-recommendations', element: <ProtectedRoute><AIRecommendations /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/threat-intel', element: <ProtectedRoute><ThreatIntel /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/terminal-console', element: <ProtectedRoute requiredRole="admin"><TerminalConsole /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/threat-hunter', element: <ProtectedRoute><ThreatHunter /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/incident-response', element: <ProtectedRoute><IncidentResponse /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '/copilot', element: <ProtectedRoute><Copilot /></ProtectedRoute>, errorElement: <RouteError /> },
      { path: '*', element: <Navigate to='/' replace />, errorElement: <RouteError /> },
    ],
    { future: { v7_startTransition: true, v7_relativeSplatPath: true } }
  );

  return (
    <AuthProvider>
      <Suspense fallback={<RouteFallback />}>
        <RouterProvider
          router={router}
          future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
        />
      </Suspense>
    </AuthProvider>
  );
}
