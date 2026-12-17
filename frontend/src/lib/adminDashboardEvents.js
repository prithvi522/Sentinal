const REFRESH_CHANNELS = new Set([
  'unidirectional_alert',
  'incident_update',
  'configuration_update',
  'benchmark_progress',
  'safety_verification_update',
]);

export function shouldRefreshAdminDashboard(channel) {
  return REFRESH_CHANNELS.has(channel);
}
