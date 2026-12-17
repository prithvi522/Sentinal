import RoleNavigation from './RoleNavigation';
import { ADMIN_NAV_GROUPS } from '../lib/portalNavigation';

export default function AdminLayout({ user, collapsed, onToggleCollapsed, onLogout }) {
  return <RoleNavigation
    role="admin"
    groups={ADMIN_NAV_GROUPS}
    user={user}
    collapsed={collapsed}
    onToggleCollapsed={onToggleCollapsed}
    onLogout={onLogout}
  />;
}
