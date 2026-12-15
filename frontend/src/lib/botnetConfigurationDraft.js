function fromSavedConfiguration(envelope) {
  return {
    text: envelope?.configuration ? JSON.stringify(envelope.configuration, null, 2) : '',
    dirty: false,
    stale: false,
    baseVersion: envelope?.configuration_version ?? null,
  };
}

export const initialBotnetConfigurationDraft = fromSavedConfiguration(null);

export function botnetConfigurationDraftReducer(state, action) {
  switch (action.type) {
    case 'edit':
      return { ...state, text: action.value, dirty: true };
    case 'server-refresh':
      if (!state.dirty) return fromSavedConfiguration(action.envelope);
      return {
        ...state,
        stale: (action.envelope?.configuration_version ?? null) !== state.baseVersion,
      };
    case 'save-confirmed':
    case 'reset-draft':
      return fromSavedConfiguration(action.envelope);
    default:
      return state;
  }
}
