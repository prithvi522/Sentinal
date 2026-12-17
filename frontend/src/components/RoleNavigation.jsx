import { useMemo, useState } from 'react';
import { Link, NavLink } from 'react-router-dom';
import { ChevronDown, LogOut, Menu, Search, X } from 'lucide-react';

const themes = {
  admin: {
    border: 'border-amber-300/20', panel: 'bg-[#100f1a]/95', desktopPanel: 'bg-[#100f1a]/75', accent: 'text-amber-100',
    active: 'border-amber-300/50 bg-amber-300/10 text-amber-100', hover: 'hover:border-amber-300/20 hover:bg-white/5',
  },
  analyst: {
    border: 'border-cyan-300/20', panel: 'bg-[#071522]/95', desktopPanel: 'bg-[#071522]/75', accent: 'text-cyan-100',
    active: 'border-cyan-300/50 bg-cyan-300/10 text-cyan-100', hover: 'hover:border-cyan-300/20 hover:bg-white/5',
  },
};

function NavigationGroups({ groups, collapsed, openGroups, setOpenGroups, query, theme, onNavigate }) {
  const normalizedQuery = query.trim().toLowerCase();
  const visibleGroups = groups.map((group) => ({
    ...group,
    items: group.items.filter((item) => `${item.label} ${item.search || ''} ${group.label}`.toLowerCase().includes(normalizedQuery)),
  })).filter((group) => group.items.length > 0);

  if (collapsed) {
    return <nav aria-label="Portal navigation" className="space-y-1">
      {visibleGroups.flatMap((group) => group.items).map((item) => <NavLink key={item.to} to={item.to} end title={item.label} aria-label={item.label} onClick={onNavigate} className={({ isActive }) => `flex items-center justify-center rounded-xl border p-3 transition ${isActive ? theme.active : `border-transparent text-white/65 ${theme.hover}`}`}>
        <item.icon size={18} />
      </NavLink>)}
    </nav>;
  }

  return <nav aria-label="Portal navigation" className="space-y-2">
    {visibleGroups.map((group) => {
      const expanded = normalizedQuery.length > 0 || openGroups[group.id] === true;
      return <section key={group.id} className="rounded-xl border border-white/5 bg-black/10">
        <button type="button" aria-expanded={expanded} onClick={() => setOpenGroups((previous) => ({ ...previous, [group.id]: !previous[group.id] }))} className="flex w-full items-center justify-between gap-2 px-3 py-2.5 text-left text-[10px] font-semibold uppercase tracking-[.18em] text-white/55 hover:text-white/80">
          <span>{group.label}</span><ChevronDown size={14} className={`shrink-0 transition-transform ${expanded ? 'rotate-180' : ''}`} />
        </button>
        {expanded && <div className="space-y-1 px-1.5 pb-1.5">
          {group.items.map((item) => <NavLink key={item.to} to={item.to} end title={item.label} onClick={onNavigate} className={({ isActive }) => `group flex items-center gap-3 rounded-lg border px-2.5 py-2.5 transition ${isActive ? theme.active : `border-transparent text-white/70 ${theme.hover}`}`}>
            <item.icon size={17} className="shrink-0" /><span className="min-w-0 truncate text-xs">{item.label}</span>
          </NavLink>)}
        </div>}
      </section>;
    })}
    {visibleGroups.length === 0 && <p className="px-3 py-4 text-sm text-white/45">No pages match that search.</p>}
  </nav>;
}

export default function RoleNavigation({ role, groups, user, collapsed, onToggleCollapsed, onLogout }) {
  const theme = themes[role];
  const dashboardPath = role === 'admin' ? '/admin/dashboard' : '/dashboard';
  const portalTitle = role === 'admin' ? 'System Control Center' : 'Security Operations Center';
  const roleTitle = role === 'admin' ? 'Administrator' : 'Security Analyst';
  const [query, setQuery] = useState('');
  const [mobileOpen, setMobileOpen] = useState(false);
  const [openGroups, setOpenGroups] = useState(() => Object.fromEntries(groups.map((group, index) => [group.id, index === 0])));
  const quickLinks = useMemo(() => groups.flatMap((group) => group.items).slice(0, 4), [groups]);
  const searchInput = <label className="flex items-center gap-2 rounded-lg border border-white/10 bg-black/25 px-3 py-2 text-white/55">
    <Search size={15} /><input value={query} onChange={(event) => {
      const nextQuery = event.target.value;
      setQuery(nextQuery);
      if (nextQuery.trim()) setOpenGroups(Object.fromEntries(groups.map((group) => [group.id, true])));
    }} type="search" aria-label="Search navigation" placeholder="Search pages" className="min-w-0 flex-1 bg-transparent text-sm text-white outline-none placeholder:text-white/35" />
    {query && <button type="button" aria-label="Clear navigation search" onClick={() => setQuery('')}><X size={14} /></button>}
  </label>;

  return <>
    <nav aria-label={`${roleTitle} quick navigation`} className={`fixed bottom-3 left-3 right-3 z-40 flex items-center gap-1 rounded-xl border ${theme.border} ${theme.panel} p-2 shadow-xl backdrop-blur lg:hidden`}>
      {quickLinks.map((item) => <NavLink key={item.to} to={item.to} end aria-label={item.label} title={item.label} className={({ isActive }) => `flex-1 rounded-lg p-2 text-center ${isActive ? theme.active : 'text-white/65'}`}>
        <item.icon size={17} className="mx-auto" /><span className="sr-only">{item.label}</span>
      </NavLink>)}
      <button type="button" onClick={() => setMobileOpen(true)} aria-label="Open all navigation" className="flex-1 rounded-lg p-2 text-white/75"><Menu size={17} className="mx-auto" /><span className="sr-only">All pages</span></button>
    </nav>

    {mobileOpen && <div className="fixed inset-0 z-[60] bg-black/70 p-3 backdrop-blur-sm lg:hidden">
      <section role="dialog" aria-modal="true" aria-label={`${roleTitle} navigation`} className={`mx-auto flex max-h-[94vh] max-w-xl flex-col rounded-2xl border ${theme.border} ${theme.panel} p-4 shadow-2xl`}>
        <div className="mb-3 flex items-center justify-between gap-3">
          <div><Link to={dashboardPath} onClick={() => setMobileOpen(false)} className={`font-display text-lg ${theme.accent}`}>SentinelAI OS</Link><p className="text-[10px] uppercase tracking-[.18em] text-white/45">{portalTitle}</p></div>
          <button type="button" onClick={() => setMobileOpen(false)} aria-label="Close navigation" className="rounded-lg border border-white/10 p-2 text-white/70"><X size={18} /></button>
        </div>
        <div className="mb-3">{searchInput}</div>
        <div className="min-h-0 flex-1 overflow-y-auto pr-1">
          <NavigationGroups groups={groups} collapsed={false} openGroups={openGroups} setOpenGroups={setOpenGroups} query={query} theme={theme} onNavigate={() => setMobileOpen(false)} />
        </div>
        <div className="mt-3 flex items-center justify-between gap-3 border-t border-white/10 pt-3">
          <span className="min-w-0 truncate text-xs text-white/60">{user?.full_name || user?.email}</span>
          <button type="button" onClick={onLogout} className="inline-flex shrink-0 items-center gap-2 rounded-lg border border-rose-300/25 px-3 py-2 text-sm text-rose-100"><LogOut size={16} />Sign out</button>
        </div>
      </section>
    </div>}

    <aside className={`relative z-10 hidden h-screen min-h-0 shrink-0 flex-col gap-4 overflow-y-auto border-r ${theme.border} ${theme.desktopPanel} p-4 backdrop-blur-xl transition-all lg:flex ${collapsed ? 'w-24' : 'w-80'}`}>
      <div className={`rounded-2xl border ${theme.border} bg-white/[.03] p-3`}>
        <div className="flex items-center justify-between gap-2">
          <Link to={dashboardPath} className={`font-display tracking-wider ${theme.accent} ${collapsed ? 'text-sm' : 'text-lg'}`}>{collapsed ? 'SAI' : 'SentinelAI OS'}</Link>
          <button type="button" onClick={onToggleCollapsed} className={`rounded-lg border ${theme.border} p-2 ${theme.accent}`} aria-label={collapsed ? `Expand ${roleTitle.toLowerCase()} navigation` : `Collapse ${roleTitle.toLowerCase()} navigation`}>{collapsed ? '»' : '«'}</button>
        </div>
        {!collapsed && <p className="mt-2 text-[10px] uppercase tracking-[.18em] text-white/45">{portalTitle}</p>}
      </div>
      {!collapsed && searchInput}
      <div className="min-h-0 flex-1">
        <NavigationGroups groups={groups} collapsed={collapsed} openGroups={openGroups} setOpenGroups={setOpenGroups} query={query} theme={theme} />
      </div>
      <div className="space-y-3 rounded-xl border border-white/10 bg-black/20 p-3">
        {!collapsed && <><p className="text-[10px] uppercase tracking-[.2em] text-white/40">{roleTitle}</p><p className="truncate text-sm text-white/85">{user?.full_name || user?.email}</p><p className="text-xs text-white/50">{role === 'admin' ? 'Database role verified' : 'Authorized monitoring and investigation'}</p></>}
        <button type="button" onClick={onLogout} aria-label={collapsed ? 'Sign out' : undefined} className="flex w-full items-center justify-center gap-2 rounded-lg border border-rose-300/25 px-3 py-2 text-sm text-rose-100 hover:bg-rose-300/10"><LogOut size={16} />{!collapsed && 'Sign out'}</button>
      </div>
    </aside>
  </>;
}
