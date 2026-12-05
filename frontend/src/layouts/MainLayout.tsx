import React, { useState } from 'react';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Bell,
  LayoutDashboard,
  LogOut,
  Moon,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  Sun,
  UsersRound,
} from 'lucide-react';
import { useAuthStore } from '../store/authStore';
import { Theme } from '../hooks/useTheme';

interface MainLayoutProps {
  theme: Theme;
  toggleTheme: () => void;
}

const MainLayout: React.FC<MainLayoutProps> = ({ theme, toggleTheme }) => {
  const navigate = useNavigate();
  const location = useLocation();
  const { user, logout } = useAuthStore();
  const [isProfileOpen, setIsProfileOpen] = useState(false);

  const menuItems = [
    { name: 'Dashboard', path: '/dashboard', icon: <LayoutDashboard size={18} /> },
    { name: 'Log Explorer', path: '/logs', icon: <ScrollText size={18} /> },
    { name: 'Alerts', path: '/alerts', icon: <ShieldAlert size={18} /> },
  ];
  const allItems = user?.role === 'admin'
    ? [...menuItems, { name: 'User Management', path: '/users', icon: <UsersRound size={18} /> }]
    : menuItems;
  const currentPage = allItems.find((item) => location.pathname.startsWith(item.path))?.name ?? 'Dashboard';
  const initials = user?.full_name
    ?.split(/\s+/)
    .map((part) => part[0])
    .slice(0, 2)
    .join('')
    .toUpperCase() || 'A';

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <Link to="/dashboard" className="brand-lockup" aria-label="CyberGuardian dashboard">
          <span className="brand-mark"><ShieldCheck size={23} strokeWidth={2.2} /></span>
          <span>
            <span className="brand-name">CyberGuardian</span>
            <span className="brand-caption" style={{ display: 'block' }}>Threat operations</span>
          </span>
        </Link>

        <p className="nav-caption">Workspace</p>
        <nav className="sidebar-nav" aria-label="Main navigation">
          {allItems.map((item) => (
            <NavLink
              key={item.path}
              to={item.path}
              className={({ isActive }) => `nav-link${isActive ? ' is-active' : ''}`}
            >
              <span className="nav-icon" aria-hidden="true">{item.icon}</span>
              <span>{item.name}</span>
            </NavLink>
          ))}
        </nav>

        <div className="sidebar-spacer" />
        <div className="operator-card">
          <span className="operator-avatar" aria-hidden="true">{initials}</span>
          <div style={{ minWidth: 0 }}>
            <p className="operator-caption">Signed in as</p>
            <p className="operator-name">{user?.full_name || 'Analyst'}</p>
            <p className="operator-role">{user?.role?.replace('_', ' ') || 'Analyst'}</p>
          </div>
        </div>
      </aside>

      <div className="workspace">
        <header className="topbar">
          <div className="topbar-context">
            <span className="eyebrow">CyberGuardian / Operations</span>
            <span className="topbar-title">{currentPage}</span>
          </div>

          <div className="topbar-actions">
            <Link to="/alerts" className="topbar-button" aria-label="Open alerts">
              <Bell size={15} aria-hidden="true" />
              <span className="button-label">Alerts</span>
            </Link>
            <div style={{ position: 'relative' }}>
              <button
                type="button"
                className="topbar-button profile-button"
                aria-label="Open account menu"
                aria-expanded={isProfileOpen}
                onClick={() => setIsProfileOpen((open) => !open)}
              >
                {initials}
              </button>
              {isProfileOpen && (
                <div className="profile-menu">
                  <div style={{ padding: '9px 10px 11px', borderBottom: '1px solid var(--border)', marginBottom: 5 }}>
                    <div style={{ color: 'var(--text-primary)', fontSize: 11, fontWeight: 700 }}>{user?.full_name || 'Analyst'}</div>
                    <div style={{ color: 'var(--text-muted)', fontSize: 10, marginTop: 4, overflowWrap: 'anywhere' }}>{user?.email}</div>
                  </div>
                  <button type="button" onClick={toggleTheme}>
                    {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
                    <span>Switch to {theme === 'dark' ? 'light' : 'dark'} theme</span>
                  </button>
                  <button type="button" className="logout-action" onClick={handleLogout}>
                    <LogOut size={15} />
                    <span>Sign out</span>
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <main className="workspace-main">
          <Outlet />
        </main>
      </div>
    </div>
  );
};

export default MainLayout;
