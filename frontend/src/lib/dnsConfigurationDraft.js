function fromSaved(envelope) {
  return {
    text: envelope?.configuration ? JSON.stringify(envelope.configuration, null, 2) : '',
    dirty: false,
    stale: false,
    baseVersion: envelope?.configuration_version ?? null,
  };
}

export const initialDnsConfigurationDraft = fromSaved(null);

export function dnsConfigurationDraftReducer(state, action) {
  switch (action.type) {
    case 'edit':
      return { ...state, text: action.value, dirty: true };
    case 'server-refresh':
      if (!state.dirty) return fromSaved(action.envelope);
      return { ...state, stale: (action.envelope?.configuration_version ?? null) !== state.baseVersion };
    case 'save-confirmed':
    case 'reset-draft':
      return fromSaved(action.envelope);
    default:
      return state;
  }
}
