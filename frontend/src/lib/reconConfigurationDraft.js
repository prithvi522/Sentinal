function draftFromConfiguration(envelope) {
  const saved = envelope?.configuration || null;
  return {
    configurationText: saved ? JSON.stringify(saved, null, 2) : '',
    metricsPublishIntervalPackets: saved?.metrics_publish_interval_packets === undefined
      ? '' : String(saved.metrics_publish_interval_packets),
    dirty: false,
    stale: false,
    baseVersion: envelope?.configuration_version ?? null,
  };
}

export const initialReconConfigurationDraft = draftFromConfiguration(null);

/** Keep the editable draft independent from background status/configuration refreshes. */
export function reconConfigurationDraftReducer(state, action) {
  switch (action.type) {
    case 'edit-json':
      return { ...state, configurationText: action.value, dirty: true };
    case 'edit-packet-interval':
      return { ...state, metricsPublishIntervalPackets: action.value, dirty: true };
    case 'server-refresh': {
      if (!state.dirty) return draftFromConfiguration(action.envelope);
      const incomingVersion = action.envelope?.configuration_version ?? null;
      return { ...state, stale: incomingVersion !== state.baseVersion };
    }
    case 'save-confirmed':
    case 'reset-draft':
      return draftFromConfiguration(action.envelope);
    default:
      return state;
  }
}
