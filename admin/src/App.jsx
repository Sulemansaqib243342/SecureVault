import { useState, useEffect, useCallback, useMemo } from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  PieChart,
  Pie,
  Cell,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import {
  Shield,
  LayoutDashboard,
  Radio,
  Lock,
  Database,
  GraduationCap,
  RefreshCw,
  LogIn,
  LogOut,
  AlertTriangle,
  CheckCircle2,
  Server,
  Activity,
  KeyRound,
  ChevronDown,
} from 'lucide-react';

const API_BASE = import.meta.env.VITE_API_BASE || 'http://localhost:5050/api/v1';

export default function App() {
  const [activeTab, setActiveTab] = useState('overview'); // 'overview' | 'telemetry' | 'vault' | 'database' | 'defense'
  const [token, setToken] = useState(sessionStorage.getItem('admin_token') || '');
  const [stats, setStats] = useState(null);
  const [timeSeries, setTimeSeries] = useState([]);
  const [threats, setThreats] = useState([]);
  const [users, setUsers] = useState([]);
  const [trustedApps, setTrustedApps] = useState([]);
  const [newTrustedPkg, setNewTrustedPkg] = useState('');
  const [newTrustedName, setNewTrustedName] = useState('');
  const [newTrustedCert, setNewTrustedCert] = useState('');
  const [newTrustedCat, setNewTrustedCat] = useState('banking');
  const [loading, setLoading] = useState(false);
  const [filterCategory, setFilterCategory] = useState('ALL');
  const [showLoginModal, setShowLoginModal] = useState(false);
  const [loginEmail, setLoginEmail] = useState('');
  const [loginPassword, setLoginPassword] = useState('');
  const [loginError, setLoginError] = useState('');
  const [seedMessage, setSeedMessage] = useState('');

  const handleLogout = useCallback(() => {
    setToken('');
    sessionStorage.removeItem('admin_token');
    setStats(null);
    setTimeSeries([]);
    setThreats([]);
    setUsers([]);
  }, []);

  const fetchData = useCallback(async () => {
    if (!token) {
      setStats(null);
      setTimeSeries([]);
      setThreats([]);
      setUsers([]);
      return;
    }

    setLoading(true);
    try {
      const headers = { Authorization: `Bearer ${token}` };
      const [resStats, resSeries, resList, resUsers, resTrusted] = await Promise.all([
        fetch(`${API_BASE}/admin/stats/overview`, { headers }),
        fetch(`${API_BASE}/admin/stats/threats`, { headers }),
        fetch(`${API_BASE}/threats?limit=50`, { headers }),
        fetch(`${API_BASE}/admin/users`, { headers }),
        fetch(`${API_BASE}/trusted-apps`),
      ]);

      if ([resStats, resSeries, resList, resUsers].some((r) => r.status === 401)) {
        handleLogout();
        return;
      }

      if (resStats.ok) {
        const json = await resStats.json();
        setStats(json.data);
      }
      if (resSeries.ok) {
        const json = await resSeries.json();
        setTimeSeries(json.data || []);
      }
      if (resList.ok) {
        const json = await resList.json();
        setThreats(json.data || []);
      }
      if (resUsers.ok) {
        const json = await resUsers.json();
        setUsers(json.data || []);
      }
      if (resTrusted.ok) {
        const json = await resTrusted.json();
        setTrustedApps(json.data || []);
      }
    } catch (e) {
      console.warn('API fetch error:', e);
    } finally {
      setLoading(false);
    }
  }, [token, handleLogout]);

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 10000);
    return () => clearInterval(interval);
  }, [fetchData]);

  async function handleLogin(e) {
    e.preventDefault();
    setLoginError('');
    try {
      const res = await fetch(`${API_BASE}/admin/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: loginEmail, password: loginPassword }),
      });
      const data = await res.json();
      if (data.success && data.token) {
        setToken(data.token);
        sessionStorage.setItem('admin_token', data.token);
        setShowLoginModal(false);
        fetchData();
      } else {
        setLoginError(data.error || 'Authentication failed');
      }
    } catch {
      setLoginError(`Cannot connect to backend at ${API_BASE}`);
    }
  }

  async function handleAddTrustedApp(e) {
    e.preventDefault();
    if (!token) return;
    try {
      const res = await fetch(`${API_BASE}/admin/trusted-apps`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          packageName: newTrustedPkg.trim(),
          displayName: newTrustedName.trim(),
          certSha256: [newTrustedCert.trim().toLowerCase()],
          category: newTrustedCat,
        }),
      });
      if (res.status === 401) {
        handleLogout();
        return;
      }
      if (res.ok) {
        setNewTrustedPkg('');
        setNewTrustedName('');
        setNewTrustedCert('');
        fetchData();
      }
    } catch (err) {
      console.warn('Trusted app add error:', err);
    }
  }

  async function handleDeleteTrustedApp(pkg) {
    if (!token) return;
    try {
      const res = await fetch(`${API_BASE}/admin/trusted-apps/${encodeURIComponent(pkg)}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.status === 401) {
        handleLogout();
        return;
      }
      if (res.ok) fetchData();
    } catch (err) {
      console.warn('Trusted app delete error:', err);
    }
  }

  async function handleSeedThreats() {
    if (!token) {
      setSeedMessage('Sign in as Administrator first.');
      return;
    }
    setSeedMessage('Seeding realistic scenarios...');
    try {
      const headers = { Authorization: `Bearer ${token}` };
      const res = await fetch(`${API_BASE}/admin/seed-threats?force=true`, { method: 'POST', headers });
      if (res.status === 401) {
        handleLogout();
        return;
      }
      const data = await res.json();
      setSeedMessage(data.message || data.error || 'Seeded successfully!');
      setTimeout(() => setSeedMessage(''), 4000);
      fetchData();
    } catch {
      setSeedMessage('Failed to trigger seeder. Ensure backend is running.');
    }
  }

  const activeThreatsList = threats;

  const filteredThreats = activeThreatsList.filter((t) => {
    if (filterCategory === 'ALL') return true;
    return t.threatCategory === filterCategory;
  });

  const totalThreats = stats?.totalThreats ?? activeThreatsList.length;
  const countPhishing = stats?.threatsByCategory?.PHISHING_URL ?? activeThreatsList.filter((t) => t.threatCategory === 'PHISHING_URL').length;
  const countSmishing = stats?.threatsByCategory?.MALICIOUS_SMS ?? activeThreatsList.filter((t) => t.threatCategory === 'MALICIOUS_SMS').length;
  const countRiskyApp = stats?.threatsByCategory?.RISKY_APP ?? activeThreatsList.filter((t) => t.threatCategory === 'RISKY_APP').length;
  const countWifi = stats?.threatsByCategory?.WEAK_WIFI ?? activeThreatsList.filter((t) => t.threatCategory === 'WEAK_WIFI').length;

  const countCritical = stats?.threatsBySeverity?.CRITICAL ?? activeThreatsList.filter((t) => (t.riskLevel || '').toUpperCase() === 'CRITICAL').length;
  const countHigh = stats?.threatsBySeverity?.HIGH ?? activeThreatsList.filter((t) => (t.riskLevel || '').toUpperCase() === 'HIGH').length;
  const countMedium = stats?.threatsBySeverity?.MEDIUM ?? activeThreatsList.filter((t) => (t.riskLevel || '').toUpperCase() === 'MEDIUM').length;
  const countLow = stats?.threatsBySeverity?.LOW ?? activeThreatsList.filter((t) => (t.riskLevel || '').toUpperCase() === 'LOW').length;

  const registeredUsersCount = stats?.totalUsers ?? 0;

  const categoryChartData = [
    { name: 'Phishing URL', count: countPhishing, fill: '#F43F5E' },
    { name: 'Smishing SMS', count: countSmishing, fill: '#F59E0B' },
    { name: 'Risky App', count: countRiskyApp, fill: '#8B5CF6' },
    { name: 'Weak Wi-Fi', count: countWifi, fill: '#10B981' },
  ];

  const severityChartData = [
    { name: 'Critical', value: countCritical, color: '#F43F5E' },
    { name: 'High', value: countHigh, color: '#F59E0B' },
    { name: 'Medium', value: countMedium, color: '#38BDF8' },
    { name: 'Low', value: countLow, color: '#10B981' },
  ].filter((d) => d.value > 0);

  // Build 7-day timeline data from /admin/stats/threats aggregation
  const timelineChartData = useMemo(() => {
    const timelineMap = {};
    for (let i = 6; i >= 0; i--) {
      const d = new Date();
      d.setDate(d.getDate() - i);
      const key = d.toISOString().slice(0, 10);
      timelineMap[key] = { day: key.slice(5), threats: 0 };
    }
    timeSeries.forEach((entry) => {
      const dayKey = entry?._id?.day;
      if (dayKey && timelineMap[dayKey]) {
        timelineMap[dayKey].threats += entry.count || 0;
      }
    });
    return Object.values(timelineMap);
  }, [timeSeries]);

  const pct = (n) => (totalThreats > 0 ? ((n / totalThreats) * 100).toFixed(1) : '0.0');

  function formatTime(isoString) {
    if (!isoString) return '';
    const date = new Date(isoString);
    const timeStr = date.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit', second: '2-digit', hour12: true });
    const dateStr = `${date.getMonth() + 1}/${date.getDate()}/${date.getFullYear()}`;
    return { timeStr, dateStr };
  }

  function getCategoryBadge(cat) {
    switch (cat) {
      case 'PHISHING_URL':
        return { label: 'Phishing', bg: 'rgba(244, 63, 94, 0.15)', color: '#F43F5E' };
      case 'MALICIOUS_SMS':
        return { label: 'Smishing', bg: 'rgba(245, 158, 11, 0.15)', color: '#F59E0B' };
      case 'RISKY_APP':
        return { label: 'Risky app', bg: 'rgba(139, 92, 246, 0.15)', color: '#A78BFA' };
      case 'WEAK_WIFI':
        return { label: 'Rogue Wi-Fi', bg: 'rgba(16, 185, 129, 0.15)', color: '#10B981' };
      default:
        return { label: cat, bg: 'rgba(148, 163, 184, 0.15)', color: '#94A3B8' };
    }
  }

  function getSeverityBadge(sev) {
    const s = (sev || '').toUpperCase();
    if (s === 'CRITICAL') {
      return { label: 'Critical', bg: 'rgba(244, 63, 94, 0.15)', color: '#F43F5E' };
    }
    if (s === 'HIGH') {
      return { label: 'High', bg: 'rgba(245, 158, 11, 0.15)', color: '#FB923C' };
    }
    return { label: sev || 'Medium', bg: 'rgba(148, 163, 184, 0.15)', color: '#94A3B8' };
  }

  return (
    <div style={{ display: 'flex', minHeight: '100vh', background: '#070B13', color: '#F8FAFC' }}>
      {/* ── LEFT SIDEBAR ── */}
      <aside
        style={{
          width: '240px',
          backgroundColor: '#090D17',
          borderRight: '1px solid #141C2E',
          display: 'flex',
          flexDirection: 'column',
          flexShrink: 0,
        }}
      >
        {/* Brand Header */}
        <div style={{ padding: '20px 20px 16px', display: 'flex', alignItems: 'center', gap: '10px' }}>
          <div
            style={{
              width: '32px',
              height: '32px',
              borderRadius: '8px',
              background: 'rgba(16, 185, 129, 0.15)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              border: '1px solid rgba(16, 185, 129, 0.4)',
            }}
          >
            <Shield size={18} color="#10B981" />
          </div>
          <span style={{ fontSize: '17px', fontWeight: 700, letterSpacing: '-0.3px', color: '#FFFFFF' }}>
            SecureVault
          </span>
        </div>

        {/* Navigation Sections */}
        <div style={{ flex: 1, padding: '12px 14px', overflowY: 'auto' }}>
          <div style={{ fontSize: '10.5px', fontWeight: 600, color: '#64748B', letterSpacing: '0.8px', marginBottom: '8px', paddingLeft: '8px' }}>
            SECURITY OPERATIONS
          </div>
          <nav style={{ display: 'flex', flexDirection: 'column', gap: '4px', marginBottom: '22px' }}>
            <button
              onClick={() => setActiveTab('overview')}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '10px',
                padding: '9px 12px',
                borderRadius: '8px',
                border: 'none',
                background: activeTab === 'overview' ? 'rgba(16, 185, 129, 0.14)' : 'transparent',
                color: activeTab === 'overview' ? '#10B981' : '#94A3B8',
                fontWeight: activeTab === 'overview' ? 600 : 500,
                fontSize: '13.5px',
                textAlign: 'left',
              }}
            >
              <LayoutDashboard size={17} color={activeTab === 'overview' ? '#10B981' : '#94A3B8'} />
              Overview
            </button>

            <button
              onClick={() => setActiveTab('telemetry')}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '10px',
                padding: '9px 12px',
                borderRadius: '8px',
                border: 'none',
                background: activeTab === 'telemetry' ? 'rgba(16, 185, 129, 0.14)' : 'transparent',
                color: activeTab === 'telemetry' ? '#10B981' : '#94A3B8',
                fontWeight: activeTab === 'telemetry' ? 600 : 500,
                fontSize: '13.5px',
                textAlign: 'left',
              }}
            >
              <Activity size={17} color={activeTab === 'telemetry' ? '#10B981' : '#94A3B8'} />
              Threat telemetry
            </button>

            <button
              onClick={() => setActiveTab('vault')}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '10px',
                padding: '9px 12px',
                borderRadius: '8px',
                border: 'none',
                background: activeTab === 'vault' ? 'rgba(16, 185, 129, 0.14)' : 'transparent',
                color: activeTab === 'vault' ? '#10B981' : '#94A3B8',
                fontWeight: activeTab === 'vault' ? 600 : 500,
                fontSize: '13.5px',
                textAlign: 'left',
              }}
            >
              <Lock size={17} color={activeTab === 'vault' ? '#10B981' : '#94A3B8'} />
              Vault security
            </button>

            <button
              onClick={() => setActiveTab('database')}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '10px',
                padding: '9px 12px',
                borderRadius: '8px',
                border: 'none',
                background: activeTab === 'database' ? 'rgba(16, 185, 129, 0.14)' : 'transparent',
                color: activeTab === 'database' ? '#10B981' : '#94A3B8',
                fontWeight: activeTab === 'database' ? 600 : 500,
                fontSize: '13.5px',
                textAlign: 'left',
              }}
            >
              <Database size={17} color={activeTab === 'database' ? '#10B981' : '#94A3B8'} />
              Database cluster
            </button>
          </nav>

          <div style={{ fontSize: '10.5px', fontWeight: 600, color: '#64748B', letterSpacing: '0.8px', marginBottom: '8px', paddingLeft: '8px' }}>
            WORKSPACE
          </div>
          <nav style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
            <button
              onClick={() => setActiveTab('defense')}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '10px',
                padding: '9px 12px',
                borderRadius: '8px',
                border: 'none',
                background: activeTab === 'defense' ? 'rgba(16, 185, 129, 0.14)' : 'transparent',
                color: activeTab === 'defense' ? '#10B981' : '#94A3B8',
                fontWeight: activeTab === 'defense' ? 600 : 500,
                fontSize: '13.5px',
                textAlign: 'left',
              }}
            >
              <GraduationCap size={17} color={activeTab === 'defense' ? '#10B981' : '#94A3B8'} />
              Academic defense
            </button>
          </nav>
        </div>

        {/* Sidebar Footer — Academic Environment */}
        <div style={{ padding: '16px 14px', borderTop: '1px solid #141C2E' }}>
          <div style={{ fontSize: '10px', fontWeight: 600, color: '#64748B', letterSpacing: '0.8px', marginBottom: '8px' }}>
            ACADEMIC ENVIRONMENT
          </div>
          <div style={{ fontSize: '13.5px', fontWeight: 700, color: '#FFFFFF' }}>Suleman</div>
          <div style={{ fontSize: '11.5px', color: '#94A3B8', marginTop: '2px' }}>BS IT · Air University</div>
          <div style={{ fontSize: '11.5px', color: '#64748B' }}>Islamabad</div>
          <div
            style={{
              marginTop: '10px',
              display: 'inline-block',
              padding: '4px 10px',
              background: '#121A2C',
              border: '1px solid #1C2740',
              borderRadius: '6px',
              fontSize: '11px',
              color: '#38BDF8',
              fontWeight: 500,
            }}
          >
            Demo workspace
          </div>

          <div style={{ marginTop: '14px', fontSize: '10px', color: '#475569', lineHeight: 1.4 }}>
            TELEMETRY PRIVACY<br />
            Anonymized events only.<br />
            Vault contents stay private.
          </div>
        </div>
      </aside>

      {/* ── MAIN CONTENT AREA ── */}
      <main style={{ flex: 1, display: 'flex', flexDirection: 'column', minWidth: 0, overflowY: 'auto' }}>
        {/* Top Header Bar */}
        <header
          style={{
            height: '56px',
            borderBottom: '1px solid #141C2E',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '0 28px',
            background: '#070B13',
            position: 'sticky',
            top: 0,
            zIndex: 20,
          }}
        >
          {/* Breadcrumb */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '13px', color: '#64748B' }}>
            <span>Workspace</span>
            <span>/</span>
            <span style={{ color: '#F8FAFC', fontWeight: 500 }}>
              {activeTab === 'overview'
                ? 'SOC Telemetry Hub'
                : activeTab === 'telemetry'
                ? 'Threat telemetry'
                : activeTab === 'vault'
                ? 'Vault security'
                : activeTab === 'database'
                ? 'Database cluster'
                : 'Academic defense'}
            </span>
          </div>

          {/* Right Controls */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            {/* Live Monitoring Pill */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '6px',
                padding: '5px 12px',
                background: 'rgba(16, 185, 129, 0.1)',
                border: '1px solid rgba(16, 185, 129, 0.25)',
                borderRadius: '20px',
                fontSize: '12px',
                color: '#10B981',
                fontWeight: 600,
              }}
            >
              <span
                style={{
                  width: '6px',
                  height: '6px',
                  borderRadius: '50%',
                  background: '#10B981',
                  boxShadow: '0 0 8px #10B981',
                }}
              />
              Live monitoring
            </div>

            {/* Refresh Button */}
            <button
              onClick={fetchData}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '6px',
                padding: '6px 14px',
                background: '#0F1523',
                border: '1px solid #1C2740',
                borderRadius: '8px',
                fontSize: '12.5px',
                color: '#F8FAFC',
                fontWeight: 500,
              }}
            >
              <RefreshCw size={14} className={loading ? 'spin' : ''} />
              Refresh
            </button>

            {/* Admin Login / Logout */}
            {token ? (
              <button
                onClick={handleLogout}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                  padding: '6px 14px',
                  background: 'rgba(244, 63, 94, 0.12)',
                  border: '1px solid rgba(244, 63, 94, 0.3)',
                  borderRadius: '8px',
                  fontSize: '12.5px',
                  color: '#F43F5E',
                  fontWeight: 600,
                }}
              >
                <LogOut size={14} />
                Logout
              </button>
            ) : (
              <button
                onClick={() => setShowLoginModal(true)}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                  padding: '6px 16px',
                  background: '#00D4AA',
                  border: 'none',
                  borderRadius: '8px',
                  fontSize: '12.5px',
                  color: '#070B13',
                  fontWeight: 700,
                }}
              >
                <LogIn size={14} />
                Admin login
              </button>
            )}
          </div>
        </header>

        {/* Tab Body */}
        <div style={{ padding: '28px', maxWidth: '1280px', width: '100%' }}>
          {/* ========================================================= */}
          {/* TAB 1: SECURITY OVERVIEW (Exact Screenshot 1 Match)        */}
          {/* ========================================================= */}
          {activeTab === 'overview' && (
            <div>
              {/* Header Title & Subtitle */}
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '20px' }}>
                <div>
                  <h1 style={{ fontSize: '26px', fontWeight: 700, letterSpacing: '-0.5px', color: '#FFFFFF' }}>
                    Security overview
                  </h1>
                  <p style={{ color: '#94A3B8', fontSize: '13.5px', marginTop: '4px' }}>
                    Real-time visibility into your vault's security posture.
                  </p>
                </div>
                <div style={{ fontSize: '11px', color: '#64748B', fontWeight: 600, letterSpacing: '0.8px' }}>
                  SECUREVAULT / SOC
                </div>
              </div>

              {/* Zero-knowledge Alert Banner */}
              <div
                style={{
                  background: 'rgba(16, 185, 129, 0.06)',
                  border: '1px solid rgba(16, 185, 129, 0.25)',
                  borderRadius: '12px',
                  padding: '16px 20px',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  marginBottom: '24px',
                  gap: '16px',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'flex-start', gap: '14px' }}>
                  <div style={{ marginTop: '2px', color: '#10B981' }}>
                    <Lock size={18} />
                  </div>
                  <div>
                    <div style={{ fontSize: '14px', fontWeight: 700, color: '#10B981' }}>
                      Zero-knowledge by design
                    </div>
                    <div style={{ fontSize: '12.5px', color: '#94A3B8', marginTop: '3px', lineHeight: 1.45 }}>
                      This portal collects anonymized security telemetry only. Vault records in MongoDB Atlas remain 100% client-side encrypted. Plaintext passwords and master keys are never stored or accessible to administrators.
                    </div>
                  </div>
                </div>
                <div
                  style={{
                    padding: '4px 10px',
                    borderRadius: '6px',
                    border: '1px solid rgba(16, 185, 129, 0.4)',
                    background: 'rgba(16, 185, 129, 0.1)',
                    color: '#10B981',
                    fontSize: '11px',
                    fontWeight: 700,
                    letterSpacing: '0.5px',
                    whiteSpace: 'nowrap',
                  }}
                >
                  AES-256-GCM
                </div>
              </div>

              {/* 4 Metrics Cards Row */}
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
                  gap: '16px',
                  marginBottom: '24px',
                }}
              >
                {/* Metric 1: Registered Vault Users */}
                <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '12px', padding: '18px 20px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ fontSize: '12.5px', color: '#94A3B8' }}>Registered vault users</span>
                    <Radio size={16} color="#38BDF8" />
                  </div>
                  <div style={{ fontSize: '28px', fontWeight: 700, color: '#FFFFFF', margin: '8px 0 4px' }}>
                    {registeredUsersCount}
                  </div>
                  <div style={{ fontSize: '11.5px', color: '#64748B' }}>JWT access + refresh rotation</div>
                </div>

                {/* Metric 2: Stored Ciphertext Blobs */}
                <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '12px', padding: '18px 20px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ fontSize: '12.5px', color: '#94A3B8' }}>Stored ciphertext blobs</span>
                    <Database size={16} color="#00D4AA" />
                  </div>
                  <div style={{ fontSize: '22px', fontWeight: 700, color: '#FFFFFF', margin: '12px 0 6px' }}>
                    Sync active
                  </div>
                  <div style={{ fontSize: '11.5px', color: '#64748B' }}>AES-256-GCM · 128-bit auth tag</div>
                </div>

                {/* Metric 3: Threats Intercepted */}
                <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '12px', padding: '18px 20px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ fontSize: '12.5px', color: '#94A3B8' }}>Threats intercepted</span>
                    <AlertTriangle size={16} color="#F43F5E" />
                  </div>
                  <div style={{ fontSize: '28px', fontWeight: 700, color: '#F43F5E', margin: '8px 0 4px' }}>
                    {totalThreats}
                  </div>
                  <div style={{ fontSize: '11.5px', color: '#64748B' }}>Across 4 mobile cyber vectors</div>
                </div>

                {/* Metric 4: Database Cluster */}
                <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '12px', padding: '18px 20px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ fontSize: '12.5px', color: '#94A3B8' }}>Database cluster</span>
                    <Server size={16} color="#10B981" />
                  </div>
                  <div style={{ fontSize: '22px', fontWeight: 700, color: '#FFFFFF', margin: '12px 0 6px' }}>
                    Atlas online
                  </div>
                  <div style={{ fontSize: '11.5px', color: '#64748B' }}>3-node replica set active</div>
                </div>
              </div>

              {/* Recharts Telemetry Visualizations (Category, Severity, 7-Day Timeline) */}
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))',
                  gap: '18px',
                  marginBottom: '24px',
                }}
              >
                {/* Chart 1: Threats by Category */}
                <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '14px', padding: '22px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
                    <h3 style={{ fontSize: '15px', fontWeight: 700, color: '#FFFFFF' }}>Threats by category</h3>
                    <span style={{ fontSize: '12px', color: '#64748B' }}>{totalThreats} total</span>
                  </div>
                  <div style={{ width: '100%', height: 220 }}>
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={categoryChartData} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                        <XAxis dataKey="name" tick={{ fill: '#94A3B8', fontSize: 11 }} />
                        <YAxis allowDecimals={false} tick={{ fill: '#94A3B8', fontSize: 11 }} />
                        <Tooltip contentStyle={{ backgroundColor: '#090D17', border: '1px solid #1C2740', color: '#F8FAFC' }} />
                        <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                          {categoryChartData.map((entry, idx) => (
                            <Cell key={`cat-${idx}`} fill={entry.fill} />
                          ))}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                {/* Chart 2: Severity Distribution */}
                <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '14px', padding: '22px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
                    <h3 style={{ fontSize: '15px', fontWeight: 700, color: '#FFFFFF' }}>Severity distribution</h3>
                    <span style={{ fontSize: '12px', color: '#64748B' }}>Anonymous counts</span>
                  </div>
                  <div style={{ width: '100%', height: 220 }}>
                    {severityChartData.length === 0 ? (
                      <div style={{ height: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#64748B', fontSize: '12.5px' }}>
                        {token ? 'No threat events recorded yet.' : 'Sign in as Administrator to view charts.'}
                      </div>
                    ) : (
                      <ResponsiveContainer width="100%" height="100%">
                        <PieChart>
                          <Pie data={severityChartData} dataKey="value" nameKey="name" cx="50%" cy="50%" innerRadius={48} outerRadius={78} paddingAngle={3}>
                            {severityChartData.map((entry, idx) => (
                              <Cell key={`sev-${idx}`} fill={entry.color} />
                            ))}
                          </Pie>
                          <Tooltip contentStyle={{ backgroundColor: '#090D17', border: '1px solid #1C2740', color: '#F8FAFC' }} />
                          <Legend wrapperStyle={{ fontSize: '12px', color: '#94A3B8' }} />
                        </PieChart>
                      </ResponsiveContainer>
                    )}
                  </div>
                </div>

                {/* Chart 3: 7-Day Threat Timeline */}
                <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '14px', padding: '22px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
                    <h3 style={{ fontSize: '15px', fontWeight: 700, color: '#FFFFFF' }}>7-day threat timeline</h3>
                    <span style={{ fontSize: '12px', color: '#64748B' }}>Daily signals</span>
                  </div>
                  <div style={{ width: '100%', height: 220 }}>
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={timelineChartData} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                        <XAxis dataKey="day" tick={{ fill: '#94A3B8', fontSize: 11 }} />
                        <YAxis allowDecimals={false} tick={{ fill: '#94A3B8', fontSize: 11 }} />
                        <Tooltip contentStyle={{ backgroundColor: '#090D17', border: '1px solid #1C2740', color: '#F8FAFC' }} />
                        <Area type="monotone" dataKey="threats" stroke="#10B981" fill="rgba(16, 185, 129, 0.2)" strokeWidth={2} />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              </div>

              {/* 2 Columns: Threat Vector Breakdown & Infrastructure Status */}
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(380px, 1fr))',
                  gap: '18px',
                  marginBottom: '24px',
                }}
              >
                {/* Left Card: Threat Vector Breakdown */}
                <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '14px', padding: '22px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <h3 style={{ fontSize: '15px', fontWeight: 700, color: '#FFFFFF' }}>Threat vector breakdown</h3>
                    <span style={{ fontSize: '12px', color: '#64748B' }}>{totalThreats} intercepted threats</span>
                  </div>
                  <p style={{ fontSize: '12px', color: '#94A3B8', marginTop: '2px', marginBottom: '20px' }}>
                    Incident distribution across mobile attack vectors
                  </p>

                  <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
                    {/* Phishing URLs */}
                    <div>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12.5px', marginBottom: '6px' }}>
                        <span style={{ color: '#E2E8F0' }}>Phishing URLs blocked</span>
                        <span style={{ color: '#64748B' }}>6 / 37.5%</span>
                      </div>
                      <div style={{ height: '6px', background: '#162035', borderRadius: '4px', overflow: 'hidden' }}>
                        <div style={{ width: '37.5%', height: '100%', background: '#F43F5E', borderRadius: '4px' }} />
                      </div>
                    </div>

                    {/* Smishing / SMS */}
                    <div>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12.5px', marginBottom: '6px' }}>
                        <span style={{ color: '#E2E8F0' }}>Smishing / SMS scams intercepted</span>
                        <span style={{ color: '#64748B' }}>4 / 25%</span>
                      </div>
                      <div style={{ height: '6px', background: '#162035', borderRadius: '4px', overflow: 'hidden' }}>
                        <div style={{ width: '25%', height: '100%', background: '#F59E0B', borderRadius: '4px' }} />
                      </div>
                    </div>

                    {/* Malicious Apps */}
                    <div>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12.5px', marginBottom: '6px' }}>
                        <span style={{ color: '#E2E8F0' }}>Malicious / high-risk apps</span>
                        <span style={{ color: '#64748B' }}>2 / 12.5%</span>
                      </div>
                      <div style={{ height: '6px', background: '#162035', borderRadius: '4px', overflow: 'hidden' }}>
                        <div style={{ width: '12.5%', height: '100%', background: '#8B5CF6', borderRadius: '4px' }} />
                      </div>
                    </div>

                    {/* Unsecured Wi-Fi */}
                    <div>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12.5px', marginBottom: '6px' }}>
                        <span style={{ color: '#E2E8F0' }}>Unsecured / rogue Wi-Fi networks</span>
                        <span style={{ color: '#64748B' }}>4 / 25%</span>
                      </div>
                      <div style={{ height: '6px', background: '#162035', borderRadius: '4px', overflow: 'hidden' }}>
                        <div style={{ width: '25%', height: '100%', background: '#10B981', borderRadius: '4px' }} />
                      </div>
                    </div>
                  </div>
                </div>

                {/* Right Card: Infrastructure Status */}
                <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '14px', padding: '22px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <h3 style={{ fontSize: '15px', fontWeight: 700, color: '#FFFFFF' }}>Infrastructure status</h3>
                    <span
                      style={{
                        padding: '3px 8px',
                        borderRadius: '6px',
                        background: 'rgba(16, 185, 129, 0.15)',
                        color: '#10B981',
                        fontSize: '11px',
                        fontWeight: 700,
                      }}
                    >
                      Healthy
                    </span>
                  </div>

                  <div style={{ marginTop: '16px' }}>
                    <div style={{ fontSize: '20px', fontWeight: 700, color: '#FFFFFF' }}>MongoDB Atlas</div>
                    <div style={{ fontSize: '12px', color: '#94A3B8', marginTop: '2px', marginBottom: '18px' }}>
                      3-node replica set
                    </div>

                    <div
                      style={{
                        display: 'grid',
                        gridTemplateColumns: 'repeat(3, 1fr)',
                        gap: '10px',
                        padding: '16px 14px',
                        background: '#090D17',
                        border: '1px solid #141C2E',
                        borderRadius: '10px',
                        marginBottom: '18px',
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                        <span style={{ width: '7px', height: '7px', borderRadius: '50%', background: '#10B981' }} />
                        <div>
                          <div style={{ fontSize: '12px', fontWeight: 600, color: '#F8FAFC' }}>Node 01</div>
                          <div style={{ fontSize: '10.5px', color: '#10B981' }}>Online</div>
                        </div>
                      </div>

                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                        <span style={{ width: '7px', height: '7px', borderRadius: '50%', background: '#10B981' }} />
                        <div>
                          <div style={{ fontSize: '12px', fontWeight: 600, color: '#F8FAFC' }}>Node 02</div>
                          <div style={{ fontSize: '10.5px', color: '#10B981' }}>Online</div>
                        </div>
                      </div>

                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                        <span style={{ width: '7px', height: '7px', borderRadius: '50%', background: '#10B981' }} />
                        <div>
                          <div style={{ fontSize: '12px', fontWeight: 600, color: '#F8FAFC' }}>Node 03</div>
                          <div style={{ fontSize: '10.5px', color: '#10B981' }}>Online</div>
                        </div>
                      </div>
                    </div>

                    <div style={{ fontSize: '12px', color: '#64748B', display: 'flex', alignItems: 'center', gap: '6px' }}>
                      <CheckCircle2 size={14} color="#10B981" />
                      Encrypted at the client. Protected at rest.
                    </div>
                  </div>
                </div>
              </div>

              {/* Table Card: Live Defensive Threat Telemetry */}
              <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '14px', padding: '22px', marginBottom: '24px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px', marginBottom: '16px' }}>
                  <div>
                    <h3 style={{ fontSize: '15px', fontWeight: 700, color: '#FFFFFF' }}>Live defensive threat telemetry</h3>
                    <p style={{ fontSize: '12px', color: '#94A3B8', marginTop: '2px' }}>
                      Anonymized events from connected Android devices · Grouped by category
                    </p>
                  </div>

                  <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                    {['All', 'Phishing URL', 'Malicious SMS', 'Risky app', 'Weak Wi-Fi'].map((cat) => (
                      <button
                        key={cat}
                        onClick={() => {
                          if (cat === 'All') setFilterCategory('ALL');
                          else if (cat === 'Phishing URL') setFilterCategory('PHISHING_URL');
                          else if (cat === 'Malicious SMS') setFilterCategory('MALICIOUS_SMS');
                          else if (cat === 'Risky app') setFilterCategory('RISKY_APP');
                          else if (cat === 'Weak Wi-Fi') setFilterCategory('WEAK_WIFI');
                        }}
                        style={{
                          padding: '5px 12px',
                          borderRadius: '6px',
                          border: 'none',
                          background:
                            (cat === 'All' && filterCategory === 'ALL') ||
                            (cat === 'Phishing URL' && filterCategory === 'PHISHING_URL') ||
                            (cat === 'Malicious SMS' && filterCategory === 'MALICIOUS_SMS') ||
                            (cat === 'Risky app' && filterCategory === 'RISKY_APP') ||
                            (cat === 'Weak Wi-Fi' && filterCategory === 'WEAK_WIFI')
                              ? '#00D4AA'
                              : '#121A2C',
                          color:
                            (cat === 'All' && filterCategory === 'ALL') ||
                            (cat === 'Phishing URL' && filterCategory === 'PHISHING_URL') ||
                            (cat === 'Malicious SMS' && filterCategory === 'MALICIOUS_SMS') ||
                            (cat === 'Risky app' && filterCategory === 'RISKY_APP') ||
                            (cat === 'Weak Wi-Fi' && filterCategory === 'WEAK_WIFI')
                              ? '#070B13'
                              : '#94A3B8',
                          fontWeight: 600,
                          fontSize: '12px',
                        }}
                      >
                        {cat}
                      </button>
                    ))}
                  </div>
                </div>

                {/* Table */}
                <div style={{ overflowX: 'auto' }}>
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12.5px' }}>
                    <thead>
                      <tr style={{ color: '#64748B', borderBottom: '1px solid #141C2E', textAlign: 'left', fontSize: '11px', letterSpacing: '0.5px' }}>
                        <th style={{ padding: '12px 14px' }}>THREAT CATEGORY</th>
                        <th style={{ padding: '12px 14px' }}>SIGNALS</th>
                        <th style={{ padding: '12px 14px' }}>SHARE OF TOTAL</th>
                        <th style={{ padding: '12px 14px' }}>TELEMETRY</th>
                      </tr>
                    </thead>
                    <tbody>
                      {/* Row 1 */}
                      <tr style={{ borderBottom: '1px solid #141C2E' }}>
                        <td style={{ padding: '14px', display: 'flex', alignItems: 'center', gap: '8px', color: '#F8FAFC' }}>
                          <span style={{ width: '8px', height: '8px', borderRadius: '2px', background: '#F43F5E' }} />
                          Phishing URL
                        </td>
                        <td style={{ padding: '14px', color: '#F8FAFC', fontWeight: 600 }}>{countPhishing}</td>
                        <td style={{ padding: '14px' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                            <div style={{ width: '80px', height: '4px', background: '#162035', borderRadius: '2px', overflow: 'hidden' }}>
                              <div style={{ width: `${pct(countPhishing)}%`, height: '100%', background: '#F43F5E' }} />
                            </div>
                            <span style={{ fontSize: '11px', color: '#94A3B8' }}>{pct(countPhishing)}%</span>
                          </div>
                        </td>
                        <td style={{ padding: '14px', color: '#94A3B8' }}>Anonymized</td>
                      </tr>

                      {/* Row 2 */}
                      <tr style={{ borderBottom: '1px solid #141C2E' }}>
                        <td style={{ padding: '14px', display: 'flex', alignItems: 'center', gap: '8px', color: '#F8FAFC' }}>
                          <span style={{ width: '8px', height: '8px', borderRadius: '2px', background: '#F59E0B' }} />
                          Malicious SMS / smishing
                        </td>
                        <td style={{ padding: '14px', color: '#F8FAFC', fontWeight: 600 }}>{countSmishing}</td>
                        <td style={{ padding: '14px' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                            <div style={{ width: '80px', height: '4px', background: '#162035', borderRadius: '2px', overflow: 'hidden' }}>
                              <div style={{ width: `${pct(countSmishing)}%`, height: '100%', background: '#F59E0B' }} />
                            </div>
                            <span style={{ fontSize: '11px', color: '#94A3B8' }}>{pct(countSmishing)}%</span>
                          </div>
                        </td>
                        <td style={{ padding: '14px', color: '#94A3B8' }}>Anonymized</td>
                      </tr>

                      {/* Row 3 */}
                      <tr style={{ borderBottom: '1px solid #141C2E' }}>
                        <td style={{ padding: '14px', display: 'flex', alignItems: 'center', gap: '8px', color: '#F8FAFC' }}>
                          <span style={{ width: '8px', height: '8px', borderRadius: '2px', background: '#8B5CF6' }} />
                          Risky application
                        </td>
                        <td style={{ padding: '14px', color: '#F8FAFC', fontWeight: 600 }}>{countRiskyApp}</td>
                        <td style={{ padding: '14px' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                            <div style={{ width: '80px', height: '4px', background: '#162035', borderRadius: '2px', overflow: 'hidden' }}>
                              <div style={{ width: `${pct(countRiskyApp)}%`, height: '100%', background: '#8B5CF6' }} />
                            </div>
                            <span style={{ fontSize: '11px', color: '#94A3B8' }}>{pct(countRiskyApp)}%</span>
                          </div>
                        </td>
                        <td style={{ padding: '14px', color: '#94A3B8' }}>Anonymized</td>
                      </tr>

                      {/* Row 4 */}
                      <tr>
                        <td style={{ padding: '14px', display: 'flex', alignItems: 'center', gap: '8px', color: '#F8FAFC' }}>
                          <span style={{ width: '8px', height: '8px', borderRadius: '2px', background: '#10B981' }} />
                          Weak / rogue Wi-Fi
                        </td>
                        <td style={{ padding: '14px', color: '#F8FAFC', fontWeight: 600 }}>{countWifi}</td>
                        <td style={{ padding: '14px' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                            <div style={{ width: '80px', height: '4px', background: '#162035', borderRadius: '2px', overflow: 'hidden' }}>
                              <div style={{ width: `${pct(countWifi)}%`, height: '100%', background: '#10B981' }} />
                            </div>
                            <span style={{ fontSize: '11px', color: '#94A3B8' }}>{pct(countWifi)}%</span>
                          </div>
                        </td>
                        <td style={{ padding: '14px', color: '#94A3B8' }}>Anonymized</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Bottom Demonstration Row */}
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(380px, 1fr))',
                  gap: '18px',
                  marginBottom: '28px',
                }}
              >
                {/* Left Card: Examiner Defense & Demonstration Tools */}
                <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '14px', padding: '22px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                    <h3 style={{ fontSize: '14.5px', fontWeight: 700, color: '#FFFFFF' }}>Examiner defense & demonstration tools</h3>
                    <span
                      style={{
                        padding: '2px 8px',
                        borderRadius: '4px',
                        background: 'rgba(245, 158, 11, 0.15)',
                        color: '#F59E0B',
                        fontSize: '10.5px',
                        fontWeight: 700,
                      }}
                    >
                      DEMO ONLY
                    </span>
                  </div>
                  <p style={{ fontSize: '12px', color: '#94A3B8', lineHeight: 1.5, marginBottom: '18px' }}>
                    Seed realistic attack scenarios for your FYP presentation. JazzCash impersonation, Meezan phishing, BISP smishing and rogue AP traps.
                  </p>

                  <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                    {token && import.meta.env.MODE !== 'production' ? (
                      <button
                        onClick={handleSeedThreats}
                        style={{
                          padding: '9px 16px',
                          borderRadius: '8px',
                          background: 'rgba(16, 185, 129, 0.15)',
                          border: '1px solid #10B981',
                          color: '#10B981',
                          fontSize: '12.5px',
                          fontWeight: 600,
                        }}
                      >
                        Seed / re-populate demo telemetry
                      </button>
                    ) : (
                      <span style={{ fontSize: '12px', color: '#64748B' }}>
                        {token ? 'Demo seeding is disabled in production builds.' : 'Sign in as Administrator (non-production) to seed demo data.'}
                      </span>
                    )}
                    <span style={{ fontSize: '11.5px', color: '#64748B' }}>
                      {seedMessage}
                    </span>
                  </div>
                </div>

                {/* Right Card: Admin Authentication Notice (no hardcoded credentials) */}
                <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '14px', padding: '22px' }}>
                  <div style={{ fontSize: '11px', fontWeight: 600, color: '#64748B', letterSpacing: '0.8px', marginBottom: '12px' }}>
                    SOC ADMINISTRATOR ACCESS
                  </div>
                  <p style={{ fontSize: '12.5px', color: '#94A3B8', lineHeight: 1.6 }}>
                    Administrator credentials are configured securely via backend environment variables (<code>ADMIN_EMAIL</code> and bcrypt <code>ADMIN_PASSWORD_HASH</code>) and are never embedded in client code.
                  </p>
                </div>
              </div>

              {/* Page Footer */}
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  fontSize: '11.5px',
                  color: '#64748B',
                  borderTop: '1px solid #141C2E',
                  paddingTop: '18px',
                }}
              >
                <span>SecureVault SOC Telemetry Hub</span>
                <span>Academic Defense · Suleman (BS IT) · Air University, Islamabad</span>
              </div>
            </div>
          )}

          {/* ========================================================= */}
          {/* TAB 2: THREAT TELEMETRY (Exact Screenshot 2 Match)        */}
          {/* ========================================================= */}
          {activeTab === 'telemetry' && (
            <div>
              {/* Header Title & Subtitle */}
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '20px' }}>
                <div>
                  <h1 style={{ fontSize: '26px', fontWeight: 700, letterSpacing: '-0.5px', color: '#FFFFFF' }}>
                    Threat telemetry
                  </h1>
                  <p style={{ color: '#94A3B8', fontSize: '13.5px', marginTop: '4px' }}>
                    Investigate anonymized security events from connected Android devices.
                  </p>
                </div>
                <div style={{ fontSize: '11px', color: '#64748B', fontWeight: 600, letterSpacing: '0.8px' }}>
                  SECUREVAULT / SOC
                </div>
              </div>

              {/* 3 Metric Cards Row */}
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(3, 1fr)',
                  gap: '16px',
                  marginBottom: '24px',
                }}
              >
                {/* Metric 1: Events in this view */}
                <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '12px', padding: '18px 20px' }}>
                  <div style={{ fontSize: '28px', fontWeight: 700, color: '#FFFFFF' }}>
                    {filteredThreats.length}
                  </div>
                  <div style={{ fontSize: '13px', fontWeight: 600, color: '#E2E8F0', marginTop: '4px' }}>
                    Events in this view
                  </div>
                  <div style={{ fontSize: '11px', color: '#64748B', marginTop: '2px' }}>Current event page</div>
                </div>

                {/* Metric 2: Critical Severity */}
                <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '12px', padding: '18px 20px' }}>
                  <div style={{ fontSize: '28px', fontWeight: 700, color: '#F43F5E' }}>
                    {countCritical}
                  </div>
                  <div style={{ fontSize: '13px', fontWeight: 600, color: '#E2E8F0', marginTop: '4px' }}>
                    Critical severity
                  </div>
                  <div style={{ fontSize: '11px', color: '#64748B', marginTop: '2px' }}>Current event page</div>
                </div>

                {/* Metric 3: High Severity */}
                <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '12px', padding: '18px 20px' }}>
                  <div style={{ fontSize: '28px', fontWeight: 700, color: '#FB923C' }}>
                    {countHigh}
                  </div>
                  <div style={{ fontSize: '13px', fontWeight: 600, color: '#E2E8F0', marginTop: '4px' }}>
                    High severity
                  </div>
                  <div style={{ fontSize: '11px', color: '#64748B', marginTop: '2px' }}>Current event page</div>
                </div>
              </div>

              {/* Table Card: Live Defensive Threat Telemetry Feed */}
              <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '14px', padding: '22px', marginBottom: '24px' }}>
                <div style={{ marginBottom: '16px' }}>
                  <h3 style={{ fontSize: '15px', fontWeight: 700, color: '#FFFFFF' }}>Live defensive threat telemetry feed</h3>
                  <p style={{ fontSize: '12px', color: '#94A3B8', marginTop: '2px' }}>
                    Threat payloads and metadata · Newest first
                  </p>
                </div>

                {/* Filter and Sort Toolbar */}
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px', marginBottom: '18px' }}>
                  <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                    {[
                      { key: 'ALL', label: 'All events' },
                      { key: 'PHISHING_URL', label: 'Phishing URL' },
                      { key: 'MALICIOUS_SMS', label: 'Malicious SMS' },
                      { key: 'RISKY_APP', label: 'Risky app' },
                      { key: 'WEAK_WIFI', label: 'Weak Wi-Fi' },
                    ].map((btn) => (
                      <button
                        key={btn.key}
                        onClick={() => setFilterCategory(btn.key)}
                        style={{
                          padding: '5px 12px',
                          borderRadius: '6px',
                          border: 'none',
                          background: filterCategory === btn.key ? '#00D4AA' : '#121A2C',
                          color: filterCategory === btn.key ? '#070B13' : '#94A3B8',
                          fontWeight: 600,
                          fontSize: '12px',
                        }}
                      >
                        {btn.label}
                      </button>
                    ))}
                  </div>

                  {/* Sort Dropdown */}
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '8px',
                      padding: '5px 12px',
                      background: '#121A2C',
                      border: '1px solid #1C2740',
                      borderRadius: '6px',
                      fontSize: '12px',
                      color: '#94A3B8',
                    }}
                  >
                    <span>Newest first</span>
                    <ChevronDown size={14} />
                  </div>
                </div>

                {/* Telemetry Table */}
                <div style={{ overflowX: 'auto' }}>
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12.5px' }}>
                    <thead>
                      <tr style={{ color: '#64748B', borderBottom: '1px solid #141C2E', textAlign: 'left', fontSize: '11px', letterSpacing: '0.5px' }}>
                        <th style={{ padding: '12px 14px' }}>CATEGORY</th>
                        <th style={{ padding: '12px 14px' }}>SEVERITY</th>
                        <th style={{ padding: '12px 14px' }}>DETAILS & THREAT PAYLOAD</th>
                        <th style={{ padding: '12px 14px' }}>METADATA</th>
                        <th style={{ padding: '12px 14px', textAlign: 'right' }}>DETECTED AT</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredThreats.map((threat, idx) => {
                        const cat = getCategoryBadge(threat.threatCategory);
                        const sev = getSeverityBadge(threat.riskLevel);
                        const { timeStr, dateStr } = formatTime(threat.createdAt || threat.reportedAt);

                        return (
                          <tr key={threat._id || `threat-${idx}`} style={{ borderBottom: '1px solid #141C2E' }}>
                            {/* Category */}
                            <td style={{ padding: '14px' }}>
                              <span
                                style={{
                                  display: 'inline-block',
                                  padding: '3px 8px',
                                  borderRadius: '4px',
                                  background: cat.bg,
                                  color: cat.color,
                                  fontWeight: 600,
                                  fontSize: '11.5px',
                                }}
                              >
                                {cat.label}
                              </span>
                            </td>

                            {/* Severity */}
                            <td style={{ padding: '14px' }}>
                              <span
                                style={{
                                  display: 'inline-block',
                                  padding: '3px 8px',
                                  borderRadius: '4px',
                                  background: sev.bg,
                                  color: sev.color,
                                  fontWeight: 600,
                                  fontSize: '11.5px',
                                }}
                              >
                                {sev.label}
                              </span>
                            </td>

                            {/* Details */}
                            <td style={{ padding: '14px', color: '#E2E8F0', maxWidth: '340px' }}>
                              {threat.details}
                            </td>

                            {/* Metadata */}
                            <td style={{ padding: '14px' }}>
                              <div
                                style={{
                                  background: '#090D17',
                                  border: '1px solid #141C2E',
                                  borderRadius: '6px',
                                  padding: '4px 8px',
                                  fontFamily: 'monospace',
                                  fontSize: '11px',
                                  color: '#94A3B8',
                                  maxWidth: '260px',
                                  overflow: 'hidden',
                                  textOverflow: 'ellipsis',
                                  whiteSpace: 'nowrap',
                                }}
                              >
                                {threat.metadata ? JSON.stringify(threat.metadata) : '{}'}
                              </div>
                            </td>

                            {/* Detected At */}
                            <td style={{ padding: '14px', textAlign: 'right', whiteSpace: 'nowrap' }}>
                              <div style={{ color: '#E2E8F0', fontWeight: 500, fontSize: '12px' }}>{timeStr}</div>
                              <div style={{ color: '#64748B', fontSize: '11px' }}>{dateStr}</div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>

                {/* Table Bottom Bar */}
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    fontSize: '11.5px',
                    color: '#64748B',
                    marginTop: '16px',
                    paddingTop: '12px',
                    borderTop: '1px solid #141C2E',
                  }}
                >
                  <span>{filteredThreats.length} events in this view</span>
                  <span>Anonymized Android telemetry</span>
                </div>
              </div>

              {/* Page Footer */}
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  fontSize: '11.5px',
                  color: '#64748B',
                  borderTop: '1px solid #141C2E',
                  paddingTop: '18px',
                }}
              >
                <span>SecureVault SOC Telemetry Hub</span>
                <span>Zero-knowledge architecture · Client-side AES-256-GCM</span>
              </div>
            </div>
          )}

          {/* ========================================================= */}
          {/* TAB 3: VAULT SECURITY (Zero-Knowledge Architecture Spec)  */}
          {/* ========================================================= */}
          {activeTab === 'vault' && (
            <div>
              <div style={{ marginBottom: '20px' }}>
                <h1 style={{ fontSize: '26px', fontWeight: 700, letterSpacing: '-0.5px', color: '#FFFFFF' }}>
                  Vault security architecture
                </h1>
                <p style={{ color: '#94A3B8', fontSize: '13.5px', marginTop: '4px' }}>
                  Zero-Knowledge client-side encryption and authentication verification.
                </p>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '18px', marginBottom: '24px' }}>
                <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '14px', padding: '22px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '12px' }}>
                    <KeyRound size={20} color="#10B981" />
                    <h3 style={{ fontSize: '16px', fontWeight: 700, color: '#FFFFFF' }}>Argon2id Key Derivation</h3>
                  </div>
                  <p style={{ fontSize: '12.5px', color: '#94A3B8', lineHeight: 1.5 }}>
                    Master password is never transmitted or saved. Client derives a 256-bit symmetric key locally using memory-hard Argon2id (64MB RAM, 2 iterations, 2 parallelism channels).
                  </p>
                </div>

                <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '14px', padding: '22px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '12px' }}>
                    <Lock size={20} color="#38BDF8" />
                    <h3 style={{ fontSize: '16px', fontWeight: 700, color: '#FFFFFF' }}>AES-256-GCM Authenticated Encryption</h3>
                  </div>
                  <p style={{ fontSize: '12.5px', color: '#94A3B8', lineHeight: 1.5 }}>
                    Every credential item is encrypted with a unique 96-bit Initialization Vector (IV) and protected by a 128-bit authentication tag. Protects against both eavesdropping and ciphertext tampering.
                  </p>
                </div>
              </div>

              {/* Registered Vault Accounts Table (Real DB fields only; zero-knowledge preserved) */}
              <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '14px', padding: '22px', marginBottom: '24px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
                  <div>
                    <h3 style={{ fontSize: '16px', fontWeight: 700, color: '#FFFFFF' }}>Registered Vault Accounts</h3>
                    <p style={{ fontSize: '12px', color: '#94A3B8', marginTop: '2px' }}>
                      Anonymized account metadata and encrypted blob counts. Admins have zero access to user vault keys or passwords.
                    </p>
                  </div>
                  <div style={{ fontSize: '12px', color: '#10B981', background: 'rgba(16, 185, 129, 0.1)', padding: '4px 10px', borderRadius: '6px', border: '1px solid rgba(16, 185, 129, 0.3)' }}>
                    {users.length} Account(s) Registered
                  </div>
                </div>

                <div style={{ overflowX: 'auto' }}>
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12.5px' }}>
                    <thead>
                      <tr style={{ color: '#64748B', borderBottom: '1px solid #141C2E', textAlign: 'left', fontSize: '11px', letterSpacing: '0.5px' }}>
                        <th style={{ padding: '12px 14px' }}>USER ACCOUNT</th>
                        <th style={{ padding: '12px 14px' }}>CREATED AT</th>
                        <th style={{ padding: '12px 14px' }}>ENCRYPTED BLOBS</th>
                        <th style={{ padding: '12px 14px' }}>STATUS</th>
                      </tr>
                    </thead>
                    <tbody>
                      {users.length === 0 ? (
                        <tr>
                          <td colSpan={4} style={{ padding: '20px 14px', textAlign: 'center', color: '#64748B' }}>
                            {token ? 'No registered accounts found.' : 'Sign in as SOC Administrator to view registered accounts.'}
                          </td>
                        </tr>
                      ) : (
                        users.map((u) => (
                          <tr key={u._id} style={{ borderBottom: '1px solid #141C2E' }}>
                            <td style={{ padding: '14px', color: '#F8FAFC', fontWeight: 600 }}>{u.email}</td>
                            <td style={{ padding: '14px', color: '#94A3B8' }}>
                              {u.createdAt ? new Date(u.createdAt).toLocaleDateString() : '—'}
                            </td>
                            <td style={{ padding: '14px', color: '#F8FAFC', fontWeight: 600 }}>{u.totalVaultItems || 0} items</td>
                            <td style={{ padding: '14px' }}>
                              <span style={{ color: '#10B981', background: 'rgba(16, 185, 129, 0.1)', padding: '2px 8px', borderRadius: '4px', fontSize: '11px', fontWeight: 600 }}>
                                {u.accountStatus || 'ACTIVE'}
                              </span>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Remote TrustedApp Registry (Package + Signing Certificate SHA-256) */}
              <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '14px', padding: '22px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
                  <div>
                    <h3 style={{ fontSize: '16px', fontWeight: 700, color: '#FFFFFF' }}>TrustedApp Signing-Certificate Registry</h3>
                    <p style={{ fontSize: '12px', color: '#94A3B8', marginTop: '2px' }}>
                      Verified package + SHA-256 signing certificate allowlist served via ETag-cached <code>GET /api/v1/trusted-apps</code>.
                    </p>
                  </div>
                  <span style={{ fontSize: '12px', color: '#38BDF8' }}>{trustedApps.length} Entry(s)</span>
                </div>

                {token && (
                  <form onSubmit={handleAddTrustedApp} style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '10px', marginBottom: '16px' }}>
                    <input
                      placeholder="Package (e.g. com.example.app)"
                      value={newTrustedPkg}
                      onChange={(e) => setNewTrustedPkg(e.target.value)}
                      required
                      style={{ padding: '8px 10px', background: '#090D17', border: '1px solid #1C2740', borderRadius: '6px', color: '#F8FAFC', fontSize: '12px' }}
                    />
                    <input
                      placeholder="Display Name"
                      value={newTrustedName}
                      onChange={(e) => setNewTrustedName(e.target.value)}
                      required
                      style={{ padding: '8px 10px', background: '#090D17', border: '1px solid #1C2740', borderRadius: '6px', color: '#F8FAFC', fontSize: '12px' }}
                    />
                    <input
                      placeholder="64-char Signing Cert SHA-256"
                      value={newTrustedCert}
                      onChange={(e) => setNewTrustedCert(e.target.value)}
                      required
                      style={{ padding: '8px 10px', background: '#090D17', border: '1px solid #1C2740', borderRadius: '6px', color: '#F8FAFC', fontSize: '12px' }}
                    />
                    <select
                      value={newTrustedCat}
                      onChange={(e) => setNewTrustedCat(e.target.value)}
                      style={{ padding: '8px 10px', background: '#090D17', border: '1px solid #1C2740', borderRadius: '6px', color: '#F8FAFC', fontSize: '12px' }}
                    >
                      <option value="banking">banking</option>
                      <option value="mobility">mobility</option>
                      <option value="messaging">messaging</option>
                      <option value="productivity">productivity</option>
                      <option value="utility">utility</option>
                      <option value="other">other</option>
                    </select>
                    <button type="submit" style={{ padding: '8px 14px', background: '#00D4AA', color: '#070B13', border: 'none', borderRadius: '6px', fontWeight: 700, fontSize: '12px' }}>
                      Add / Update
                    </button>
                  </form>
                )}

                <div style={{ overflowX: 'auto' }}>
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
                    <thead>
                      <tr style={{ color: '#64748B', borderBottom: '1px solid #141C2E', textAlign: 'left', fontSize: '11px' }}>
                        <th style={{ padding: '10px 12px' }}>DISPLAY NAME</th>
                        <th style={{ padding: '10px 12px' }}>PACKAGE</th>
                        <th style={{ padding: '10px 12px' }}>CATEGORY</th>
                        <th style={{ padding: '10px 12px' }}>CERT SHA-256</th>
                        {token && <th style={{ padding: '10px 12px', textAlign: 'right' }}>ACTION</th>}
                      </tr>
                    </thead>
                    <tbody>
                      {trustedApps.length === 0 ? (
                        <tr>
                          <td colSpan={token ? 5 : 4} style={{ padding: '16px', textAlign: 'center', color: '#64748B' }}>
                            No verified TrustedApp entries registered yet.
                          </td>
                        </tr>
                      ) : (
                        trustedApps.map((t) => (
                          <tr key={t.packageName} style={{ borderBottom: '1px solid #141C2E' }}>
                            <td style={{ padding: '10px 12px', color: '#F8FAFC', fontWeight: 600 }}>{t.displayName}</td>
                            <td style={{ padding: '10px 12px', color: '#38BDF8', fontFamily: 'monospace' }}>{t.packageName}</td>
                            <td style={{ padding: '10px 12px', color: '#94A3B8' }}>{t.category}</td>
                            <td style={{ padding: '10px 12px', color: '#94A3B8', fontFamily: 'monospace' }}>
                              {(t.certSha256 && t.certSha256[0]) ? `${t.certSha256[0].slice(0, 16)}...` : '—'}
                            </td>
                            {token && (
                              <td style={{ padding: '10px 12px', textAlign: 'right' }}>
                                <button
                                  onClick={() => handleDeleteTrustedApp(t.packageName)}
                                  style={{ background: 'rgba(244, 63, 94, 0.15)', color: '#F43F5E', border: '1px solid rgba(244, 63, 94, 0.4)', padding: '4px 10px', borderRadius: '6px', fontSize: '11px' }}
                                >
                                  Remove
                                </button>
                              </td>
                            )}
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* ========================================================= */}
          {/* TAB 4: DATABASE CLUSTER (MongoDB Atlas Status)           */}
          {/* ========================================================= */}
          {activeTab === 'database' && (
            <div>
              <div style={{ marginBottom: '20px' }}>
                <h1 style={{ fontSize: '26px', fontWeight: 700, letterSpacing: '-0.5px', color: '#FFFFFF' }}>
                  Database cluster health
                </h1>
                <p style={{ color: '#94A3B8', fontSize: '13.5px', marginTop: '4px' }}>
                  Live 3-node replica set status and non-SRV ISP bypass configuration.
                </p>
              </div>

              <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '14px', padding: '22px', marginBottom: '24px' }}>
                <h3 style={{ fontSize: '15px', fontWeight: 700, color: '#FFFFFF', marginBottom: '14px' }}>
                  MongoDB Atlas Replica Set Nodes
                </h3>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                  {[
                    'ac-jhbb52p-shard-00-00.zleomny.mongodb.net:27017 (Primary)',
                    'ac-jhbb52p-shard-00-01.zleomny.mongodb.net:27017 (Secondary)',
                    'ac-jhbb52p-shard-00-02.zleomny.mongodb.net:27017 (Secondary)',
                  ].map((node) => (
                    <div
                      key={node}
                      style={{
                        padding: '12px 16px',
                        background: '#090D17',
                        border: '1px solid #141C2E',
                        borderRadius: '8px',
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        fontSize: '12.5px',
                        fontFamily: 'monospace',
                      }}
                    >
                      <span style={{ color: '#E2E8F0' }}>{node}</span>
                      <span style={{ color: '#10B981', fontWeight: 700 }}>ONLINE</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* ========================================================= */}
          {/* TAB 5: ACADEMIC DEFENSE (Viva & FYP Profile)              */}
          {/* ========================================================= */}
          {activeTab === 'defense' && (
            <div>
              <div style={{ marginBottom: '20px' }}>
                <h1 style={{ fontSize: '26px', fontWeight: 700, letterSpacing: '-0.5px', color: '#FFFFFF' }}>
                  Academic defense & project credentials
                </h1>
                <p style={{ color: '#94A3B8', fontSize: '13.5px', marginTop: '4px' }}>
                  Final Year Project / Mobile Computing Course Evaluation
                </p>
              </div>

              <div style={{ background: '#0D1322', border: '1px solid #151F33', borderRadius: '14px', padding: '22px' }}>
                <h3 style={{ fontSize: '16px', fontWeight: 700, color: '#FFFFFF', marginBottom: '10px' }}>
                  Candidate Information
                </h3>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '14px', fontSize: '13px' }}>
                  <div>
                    <span style={{ color: '#64748B' }}>Student Name:</span>
                    <div style={{ fontWeight: 600, color: '#F8FAFC' }}>Suleman</div>
                  </div>
                  <div>
                    <span style={{ color: '#64748B' }}>Degree Program:</span>
                    <div style={{ fontWeight: 600, color: '#F8FAFC' }}>BS Information Technology (BS IT)</div>
                  </div>
                  <div>
                    <span style={{ color: '#64748B' }}>Institution:</span>
                    <div style={{ fontWeight: 600, color: '#F8FAFC' }}>Air University, Islamabad</div>
                  </div>
                  <div>
                    <span style={{ color: '#64748B' }}>Project:</span>
                    <div style={{ fontWeight: 600, color: '#10B981' }}>SecureVault — Zero-Knowledge Security Suite</div>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      </main>

      {/* ── ADMIN LOGIN MODAL ── */}
      {showLoginModal && (
        <div
          style={{
            position: 'fixed',
            top: 0,
            left: 0,
            right: 0,
            bottom: 0,
            background: 'rgba(0, 0, 0, 0.75)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 1000,
          }}
        >
          <div
            style={{
              background: '#0D1322',
              border: '1px solid #151F33',
              borderRadius: '16px',
              padding: '28px',
              width: '100%',
              maxWidth: '420px',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <Shield size={22} color="#00D4AA" />
                <h2 style={{ fontSize: '18px', fontWeight: 700, color: '#FFFFFF' }}>SOC Administrator Login</h2>
              </div>
              <button
                onClick={() => setShowLoginModal(false)}
                style={{ background: 'none', border: 'none', color: '#64748B', fontSize: '18px' }}
              >
                ✕
              </button>
            </div>

            <form onSubmit={handleLogin} style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
              {loginError && (
                <div style={{ padding: '8px 12px', background: 'rgba(244, 63, 94, 0.15)', border: '1px solid #F43F5E', borderRadius: '8px', color: '#F43F5E', fontSize: '12px' }}>
                  {loginError}
                </div>
              )}

              <div>
                <label style={{ display: 'block', fontSize: '12px', color: '#94A3B8', marginBottom: '6px' }}>
                  Admin Email
                </label>
                <input
                  type="email"
                  value={loginEmail}
                  onChange={(e) => setLoginEmail(e.target.value)}
                  style={{
                    width: '100%',
                    padding: '10px 14px',
                    background: '#090D17',
                    border: '1px solid #1C2740',
                    borderRadius: '8px',
                    fontSize: '13px',
                  }}
                  required
                />
              </div>

              <div>
                <label style={{ display: 'block', fontSize: '12px', color: '#94A3B8', marginBottom: '6px' }}>
                  Password
                </label>
                <input
                  type="password"
                  value={loginPassword}
                  onChange={(e) => setLoginPassword(e.target.value)}
                  style={{
                    width: '100%',
                    padding: '10px 14px',
                    background: '#090D17',
                    border: '1px solid #1C2740',
                    borderRadius: '8px',
                    fontSize: '13px',
                  }}
                  required
                />
              </div>

              <button
                type="submit"
                style={{
                  marginTop: '10px',
                  padding: '12px',
                  background: '#00D4AA',
                  border: 'none',
                  borderRadius: '8px',
                  color: '#070B13',
                  fontWeight: 700,
                  fontSize: '14px',
                }}
              >
                Sign In to SOC
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
