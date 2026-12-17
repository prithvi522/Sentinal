function fromSaved(envelope) {
  return {
    text: typeof envelope?.configuration_text === 'string'
      ? envelope.configuration_text
      : envelope?.configuration ? JSON.stringify(envelope.configuration, null, 2) : '',
    dirty: false,
    stale: false,
    baseVersion: envelope?.configuration_version ?? null,
  };
}

export const initialExfiltrationConfigurationDraft = fromSaved(null);

/** Polling and rejected saves never replace an administrator's active draft. */
export function exfiltrationConfigurationDraftReducer(state, action) {
  switch (action.type) {
    case 'edit': return { ...state, text: action.value, dirty: true };
    case 'server-refresh':
      if (!state.dirty) return fromSaved(action.envelope);
      return { ...state, stale: (action.envelope?.configuration_version ?? null) !== state.baseVersion };
    case 'save-confirmed':
    case 'reset-draft': return fromSaved(action.envelope);
    default: return state;
  }
}
