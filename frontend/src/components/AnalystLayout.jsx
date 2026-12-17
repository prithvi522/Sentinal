import RoleNavigation from './RoleNavigation';
import { ANALYST_NAV_GROUPS } from '../lib/portalNavigation';

export default function AnalystLayout({ user, collapsed, onToggleCollapsed, onLogout }) {
  return <RoleNavigation
    role="analyst"
    groups={ANALYST_NAV_GROUPS}
    user={user}
    collapsed={collapsed}
    onToggleCollapsed={onToggleCollapsed}
    onLogout={onLogout}
  />;
}
