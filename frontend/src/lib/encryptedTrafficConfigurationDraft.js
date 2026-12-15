function fromSaved(envelope) {
  return {
    text: envelope?.configuration ? JSON.stringify(envelope.configuration, null, 2) : '',
    dirty: false,
    stale: false,
    baseVersion: envelope?.configuration_version ?? null,
  };
}

export const initialEncryptedTrafficConfigurationDraft = fromSaved(null);

/** Background refreshes never replace an administrator's unsaved configuration. */
export function encryptedTrafficConfigurationDraftReducer(state, action) {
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
