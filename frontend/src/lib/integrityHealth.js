export function assembleIntegrityHealth(ingestion, capture, adminReadiness = null) {
  const available = ingestion != null || capture != null;
  const ready = ingestion?.status === 'healthy' && ingestion?.database === 'healthy';
  return {
    status: !available ? 'unavailable' : ready ? 'ready' : 'degraded',
    backend: 'responding',
    database: ingestion?.database || 'unavailable',
    pcap_parser: ingestion?.parser || 'unavailable',
    metadata_storage: ingestion?.metadata_storage || 'unavailable',
    capture: capture ? {
      status: capture.ui_state || capture.status || 'unavailable',
      interface: capture.interface_name || capture.interface || null,
      error: capture.error || null,
      records_received: capture.metrics?.packets_received ?? null,
      records_validated: capture.metrics?.packets_validated ?? null,
      queue_drops: capture.metrics?.queue_drops ?? null,
    } : null,
    sih_workers: Number.isInteger(adminReadiness?.active_worker_count)
      ? adminReadiness.active_worker_count
      : null,
    reason: ingestion?.reason || capture?.error || null,
    physical_one_way_isolation: capture?.passive?.physical_one_way_isolation || 'NOT_VERIFIED_BY_SOFTWARE',
  };
}
