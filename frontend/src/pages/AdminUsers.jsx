import { useCallback, useEffect, useState } from 'react';
import AppShell from '../components/AppShell';
import { DashboardPanel } from '../components/RoleDashboardComponents';
import { api } from '../lib/api';

const input = 'w-full rounded-lg border border-white/15 bg-black/25 p-2 text-sm text-white';
const errorText = (error) => {
  const detail = error?.response?.data?.detail;
  if (Array.isArray(detail)) return detail.map((item) => `${item.loc?.slice(-1)[0] || 'field'}: ${item.msg}`).join(' · ');
  return typeof detail === 'string' ? detail : error?.message || 'Request failed.';
};

export default function AdminUsers() {
  const [users, setUsers] = useState({ items: [], total: null });
  const [offset, setOffset] = useState(0);
  const [form, setForm] = useState({ email: '', full_name: '', password: '' });
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try { const { data } = await api.get('/admin/users', { params: { limit: 50, offset } }); setUsers(data); setError(''); }
    catch (requestError) { setError(errorText(requestError)); }
  }, [offset]);
  useEffect(() => { void load(); }, [load]);

  async function createAnalyst(event) {
    event.preventDefault();
    setBusy(true); setMessage(''); setError('');
    try {
      const { data } = await api.post('/admin/users/analysts', form);
      setMessage(`Analyst account created for ${data.email}. The role was assigned by the backend.`);
      setForm({ email: '', full_name: '', password: '' });
      setOffset(0);
      await load();
    } catch (requestError) { setError(errorText(requestError)); }
    finally { setBusy(false); }
  }

  return <AppShell><div className="space-y-5">
    <header className="rounded-2xl border border-amber-300/20 bg-amber-300/5 p-5"><p className="text-[10px] uppercase tracking-[.24em] text-amber-100/65">Administrator workspace</p><h1 className="mt-2 font-display text-3xl text-amber-100">User Management</h1><p className="mt-2 text-sm text-white/60">View existing accounts and provision analyst accounts with the existing password hashing. This form cannot create administrator accounts.</p></header>
    {message && <p role="status" className="rounded-lg border border-emerald-300/20 p-3 text-sm text-emerald-100">{message}</p>}{error && <p role="alert" className="rounded-lg border border-rose-300/20 p-3 text-sm text-rose-100">{error}</p>}
    <DashboardPanel title="Provision Analyst" subtitle="Password is sent to the existing backend over the configured API transport and hashed before storage.">
      <form onSubmit={createAnalyst} className="grid gap-3 md:grid-cols-2">
        <label className="text-xs text-white/55">Name<input className={input} required maxLength={255} value={form.full_name} onChange={(event) => setForm((value) => ({ ...value, full_name: event.target.value }))}/></label>
        <label className="text-xs text-white/55">Email<input className={input} required type="email" value={form.email} onChange={(event) => setForm((value) => ({ ...value, email: event.target.value }))}/></label>
        <label className="text-xs text-white/55 md:col-span-2">Temporary password (12–128 characters)<input className={input} required type="password" minLength={12} maxLength={128} autoComplete="new-password" value={form.password} onChange={(event) => setForm((value) => ({ ...value, password: event.target.value }))}/></label>
        <button disabled={busy} className="rounded-lg border border-amber-200/30 bg-amber-200/10 px-4 py-2 text-sm text-amber-100 disabled:opacity-40">{busy ? 'Creating analyst…' : 'Create analyst account'}</button>
      </form>
    </DashboardPanel>
    <DashboardPanel title="Existing Accounts" subtitle="Password hashes and credentials are never returned. Activation, role reassignment, and password reset workflows are not exposed here because no supported backend workflow currently exists.">
      {users.items.length ? <div className="overflow-x-auto"><table className="w-full min-w-[640px] text-left text-sm"><thead className="text-xs text-white/45"><tr>{['Account','Role','State','Created'].map((heading) => <th key={heading} className="p-2">{heading}</th>)}</tr></thead><tbody>{users.items.map((user) => <tr key={user.id} className="border-t border-white/10 text-white/75"><td className="p-2">{user.full_name}<span className="block text-xs text-white/45">{user.email}</span></td><td className="p-2">{user.role}</td><td className="p-2">{user.is_active ? 'ACTIVE' : 'INACTIVE'}</td><td className="p-2">{user.created_at ? new Date(user.created_at).toLocaleString() : 'UNAVAILABLE'}</td></tr>)}</tbody></table><div className="mt-3 flex items-center justify-between text-xs text-white/50"><span>{users.total == null ? 'UNAVAILABLE' : `${users.total} accounts`}</span><div className="flex gap-2"><button disabled={!offset} onClick={() => setOffset(Math.max(0, offset - 50))} className="rounded border border-white/15 px-3 py-1 disabled:opacity-35">Previous</button><button disabled={users.total == null || offset + 50 >= users.total} onClick={() => setOffset(offset + 50)} className="rounded border border-white/15 px-3 py-1 disabled:opacity-35">Next</button></div></div></div> : <p className="text-sm text-white/50">No account rows are available or the user API is unavailable.</p>}
    </DashboardPanel>
  </div></AppShell>;
}
