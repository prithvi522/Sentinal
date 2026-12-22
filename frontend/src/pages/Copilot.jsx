import { useEffect, useRef, useState } from 'react';
import AppShell from '../components/AppShell';
import TypingText from '../components/TypingText';
import { api } from '../lib/api';

const quickCommands = [
  'Analyze this threat',
  'Explain this vulnerability',
  'Generate secure code',
  'How severe is this attack?',
];

export default function Copilot() {
  const [message, setMessage] = useState('Analyze this threat pattern for immediate containment actions.');
  const [messages, setMessages] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [provider, setProvider] = useState('auto');
  const chatScrollRef = useRef(null);
  const [capabilities, setCapabilities] = useState([]);
  const [selectedCapability, setSelectedCapability] = useState('');
  const [capabilitySubject, setCapabilitySubject] = useState('');
  const [huntFilters, setHuntFilters] = useState('{\n  "severity": "HIGH"\n}');
  const [capabilityResult, setCapabilityResult] = useState(null);
  const [capabilityError, setCapabilityError] = useState('');
  const [capabilityLoading, setCapabilityLoading] = useState(false);

  useEffect(() => {
    let active = true;
    api.get('/copilot/capabilities')
      .then(({ data }) => {
        if (!active) return;
        const actions = Array.isArray(data?.actions) ? data.actions : [];
        setCapabilities(actions);
        if (actions.length) setSelectedCapability((current) => current || actions[0].capability_id);
      })
      .catch((requestError) => {
        if (active) setCapabilityError(requestError?.response?.data?.detail || 'Capability registry is unavailable.');
      });
    return () => { active = false; };
  }, []);

  function scrollChatToBottom() {
    const chatPanel = chatScrollRef.current;
    if (!chatPanel) return;
    chatPanel.scrollTop = chatPanel.scrollHeight;
  }

  async function ask() {
    const userMessage = message.trim();
    if (!userMessage || loading) return;

    setLoading(true);
    setError('');
    try {
      const nextMessages = [...messages, { role: 'user', content: userMessage }];
      setMessages(nextMessages);
      setMessage('');
      requestAnimationFrame(scrollChatToBottom);
      const { data } = await api.post(
        '/copilot/chat',
        {
          message: userMessage,
          context: { module: 'soc_assistant' },
          history: nextMessages,
          provider,
        },
        { timeout: 60000 }
      );
      setMessages((current) => [...current, { role: 'assistant', content: data.answer, provider: data.provider, status: data.status, reason: data.reason }]);
      requestAnimationFrame(scrollChatToBottom);
    } catch (requestError) {
      const isTimeout = requestError?.code === 'ECONNABORTED' || /timeout/i.test(requestError?.message || '');
      setError(
        isTimeout
          ? 'The Copilot request took longer than 60 seconds. The backend AI provider is slow or unavailable right now.'
          : requestError?.response?.data?.detail || requestError?.message || 'Copilot request failed.'
      );
    } finally {
      setLoading(false);
    }
  }

  const activeCapability = capabilities.find((item) => item.capability_id === selectedCapability);

  async function runCapability() {
    if (!activeCapability || capabilityLoading) return;
    setCapabilityLoading(true);
    setCapabilityError('');
    setCapabilityResult(null);
    try {
      const body = { capability_id: activeCapability.capability_id };
      if (activeCapability.required_input === 'filters') {
        const parsed = JSON.parse(huntFilters);
        if (!parsed || Array.isArray(parsed) || typeof parsed !== 'object') throw new Error('Filters must be a JSON object.');
        body.filters = parsed;
      } else {
        body.subject_value = capabilitySubject.trim();
      }
      const { data } = await api.post('/copilot/capabilities/run', body);
      setCapabilityResult(data);
    } catch (requestError) {
      const detail = requestError?.response?.data?.detail;
      setCapabilityError(typeof detail === 'string' ? detail : detail ? JSON.stringify(detail) : requestError?.message || 'Capability request failed.');
    } finally {
      setCapabilityLoading(false);
    }
  }

  return (
    <AppShell>
      <div className="flex min-h-[calc(100vh-19rem)] flex-col space-y-4">
        <h1 className="font-display text-3xl text-cyan">AI Security Copilot Chat</h1>
        <section className="glass-card space-y-3 p-4" aria-labelledby="copilot-capabilities-heading">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 id="copilot-capabilities-heading" className="font-display text-xl text-white">Evidence-backed security actions</h2>
              <p className="mt-1 text-sm text-white/60">Read-only actions query stored records. No external lookups or enforcement commands run here.</p>
            </div>
            <span className="rounded border border-cyan/30 px-2 py-1 text-xs text-cyan">{capabilities.length} registered</span>
          </div>
          {capabilityError ? <p role="alert" className="rounded border border-red-400/30 bg-red-500/10 px-3 py-2 text-sm text-red-200">{capabilityError}</p> : null}
          <div className="grid gap-3 md:grid-cols-[minmax(12rem,0.8fr)_minmax(16rem,1.2fr)_auto] md:items-end">
            <label className="space-y-1 text-sm text-white/70">
              <span>Capability</span>
              <select value={selectedCapability} onChange={(event) => { setSelectedCapability(event.target.value); setCapabilityResult(null); }} className="w-full rounded border border-cyan/30 bg-black/40 p-2 text-white">
                {capabilities.map((item) => <option key={item.capability_id} value={item.capability_id}>{item.name}</option>)}
              </select>
            </label>
            {activeCapability?.required_input === 'filters' ? (
              <label className="space-y-1 text-sm text-white/70">
                <span>Allowed filters (JSON object)</span>
                <input value={huntFilters} onChange={(event) => setHuntFilters(event.target.value)} className="w-full rounded border border-cyan/30 bg-black/40 p-2 font-mono text-white" aria-label="Allowed filters JSON" />
              </label>
            ) : (
              <label className="space-y-1 text-sm text-white/70">
                <span>{activeCapability?.required_input || 'Record identifier'}</span>
                <input value={capabilitySubject} onChange={(event) => setCapabilitySubject(event.target.value)} className="w-full rounded border border-cyan/30 bg-black/40 p-2 text-white" placeholder="Enter an existing record identifier" />
              </label>
            )}
            <button type="button" onClick={runCapability} disabled={!activeCapability || capabilityLoading || (activeCapability?.required_input !== 'filters' && !capabilitySubject.trim())} className="rounded bg-cyan px-4 py-2 font-semibold text-black disabled:cursor-not-allowed disabled:opacity-50">
              {capabilityLoading ? 'Querying…' : 'Run read-only action'}
            </button>
          </div>
          {activeCapability ? <p className="text-xs text-white/50">{activeCapability.description} Evidence: {activeCapability.evidence_source}. {activeCapability.last_verification_status}.</p> : null}
          {capabilityResult ? <div className="max-h-72 overflow-auto rounded border border-white/10 bg-black/30 p-3" aria-live="polite">
            <p className="mb-2 text-sm text-cyan">{capabilityResult.status}: {capabilityResult.summary}</p>
            <pre className="whitespace-pre-wrap break-words text-xs text-white/70">{JSON.stringify({ evidence_count: capabilityResult.evidence_count, evidence: capabilityResult.evidence, provenance: capabilityResult.provenance }, null, 2)}</pre>
          </div> : null}
        </section>
        <div className="glass-card flex min-h-0 flex-1 flex-col gap-4 p-4">
          <div className="flex flex-wrap items-center gap-2 text-sm text-white/70">
            <span className="uppercase tracking-[0.2em] text-white/50">Provider</span>
            <button onClick={() => setProvider('auto')} className={`px-3 py-1 rounded border ${provider === 'auto' ? 'border-cyan text-cyan bg-cyan/10' : 'border-white/15 hover:border-cyan/40'}`}>
              Auto
            </button>
            <button onClick={() => setProvider('azure')} className={`px-3 py-1 rounded border ${provider === 'azure' ? 'border-cyan text-cyan bg-cyan/10' : 'border-white/15 hover:border-cyan/40'}`}>
              Azure OpenAI
            </button>
            {/* <button onClick={() => setProvider('openai')} className={`px-3 py-1 rounded border ${provider === 'openai' ? 'border-cyan text-cyan bg-cyan/10' : 'border-white/15 hover:border-cyan/40'}`}>
              OpenAI
            </button>
            <button onClick={() => setProvider('gemini')} className={`px-3 py-1 rounded border ${provider === 'gemini' ? 'border-cyan text-cyan bg-cyan/10' : 'border-white/15 hover:border-cyan/40'}`}>
              Gemini
            </button> */}
          </div>
          <div className="flex flex-wrap gap-2">
            {quickCommands.map((cmd) => (
              <button key={cmd} onClick={() => setMessage(cmd)} className="px-3 py-1 rounded border border-cyan/40 text-cyan hover:bg-cyan/10 text-sm">
                {cmd}
              </button>
            ))}
          </div>
          {error ? <div className="rounded border border-red-400/30 bg-red-500/10 px-3 py-2 text-sm text-red-200">{error}</div> : null}
          <div ref={chatScrollRef} className="min-h-[14rem] flex-1 space-y-3 overflow-y-auto overscroll-contain pr-1">
            {messages.length === 0 ? (
              <p className="text-white/60">Start a conversation. Ask for containment steps, explain a vulnerability, or request secure code guidance.</p>
            ) : null}

            {messages.map((entry, index) => (
              <div key={`${entry.role}-${index}`} className={`flex ${entry.role === 'user' ? 'justify-end' : 'justify-start'}`}>
                <div className={`max-w-3xl rounded-2xl px-4 py-3 border ${entry.role === 'user' ? 'bg-cyan/10 border-cyan/30 text-white' : 'bg-black/35 border-lime/20 text-lime'}`}>
                  {entry.role === 'assistant' ? (
                    <div className="mb-2 flex flex-wrap items-center gap-2 text-[11px] text-lime/70">
                      <span className="uppercase tracking-[0.2em]">{entry.provider === 'azure' ? 'Azure' : entry.provider === 'openai' ? 'OpenAI' : entry.provider === 'gemini' ? 'Gemini' : 'Fallback'}</span>
                      {entry.status ? <span className={`uppercase tracking-[0.2em] ${entry.status === 'ready' ? 'text-emerald-300' : 'text-amber-300'}`}>{entry.status === 'ready' ? 'Live' : 'Fallback'}</span> : null}
                      {entry.reason ? <span className="max-w-full break-words normal-case leading-relaxed tracking-normal text-white/45">{entry.reason}</span> : null}
                    </div>
                  ) : null}
                  {entry.role === 'assistant' ? <TypingText text={entry.content} /> : <p className="whitespace-pre-wrap">{entry.content}</p>}
                </div>
              </div>
            ))}
          </div>

          <textarea
            value={message}
            onChange={(e) => setMessage(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault();
                ask();
              }
            }}
            rows={3}
            className="w-full p-3 bg-black/40 rounded border border-cyan/30"
            placeholder="Ask the security copilot something..."
          />
          <button onClick={ask} disabled={loading} className="px-4 py-2 rounded bg-cyan text-black font-semibold">
            {loading ? 'Copilot is typing...' : 'Send'}
          </button>
        </div>
      </div>
    </AppShell>
  );
}
