
import { Fragment, useCallback, useEffect, useMemo, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  Bell,
  CheckCircle2,
  ChevronRight,
  ChevronLeft,
  Clock3,
  Eye,
  Filter,
  Fingerprint,
  LayoutDashboard,
  LockKeyhole,
  Menu,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  XCircle,
  Zap,
  X,
} from 'lucide-react'
import {
  Area,
  AreaChart,
  CartesianGrid,
  Pie,
  PieChart,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import './App.css'

const API_BASE = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000'

async function fetchJSON(path) {
  const response = await fetch(`${API_BASE}${path}`, { credentials: 'include' })
  if (!response.ok) {
    throw new Error(`${path} returned HTTP ${response.status}`)
  }
  return response.json()
}

function formatTime(value) {
  if (!value) return '—'
  const date = new Date(value)
  return Number.isNaN(date.getTime())
    ? value
    : date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

function formatDate(value) {
  if (!value) return '—'
  const date = new Date(value)
  return Number.isNaN(date.getTime())
    ? value
    : date.toLocaleString()
}

function MetricCard({ title, value, subtitle, icon: Icon, tone = 'blue', trend }) {
  return (
    <article className="metric-card">
      <div className="metric-top">
        <span className={`metric-icon ${tone}`}><Icon size={19} /></span>
        <span className="metric-label">{title}</span>
        {trend && <span className="metric-trend">{trend}</span>}
      </div>
      <div className="metric-value">{value ?? 0}</div>
      <div className="metric-subtitle">{subtitle}</div>
    </article>
  )
}

function RiskBadge({ level }) {
  const risk = (level || 'LOW').toUpperCase()
  return <span className={`risk-badge ${risk.toLowerCase()}`}>{risk}</span>
}

function DecisionBadge({ decision }) {
  const allowed = decision === 'ALLOW'
  return (
    <span className={`decision-badge ${allowed ? 'allowed' : 'blocked'}`}>
      {allowed ? <CheckCircle2 size={13} /> : <XCircle size={13} />}
      {decision || 'UNKNOWN'}
    </span>
  )
}

function EmptyState({ icon: Icon = Activity, title, message }) {
  return (
    <div className="empty-state">
      <Icon size={28} />
      <strong>{title}</strong>
      <span>{message}</span>
    </div>
  )
}

function App() {
 const [overview, setOverview] = useState(null)
  const [incidents, setIncidents] = useState([])
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [error, setError] = useState('')
  const [lastUpdated, setLastUpdated] = useState(null)
  const [filter, setFilter] = useState('ALL')
  const [selectedIncident, setSelectedIncident] = useState(null)
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const [activity, setActivity] = useState([])
  const [audit, setAudit] = useState(null)

const [auditLoading, setAuditLoading] = useState(false)
  const [auditEvents, setAuditEvents] = useState([])
  const [auditSearch, setAuditSearch] = useState('')
  const [appliedAuditSearch, setAppliedAuditSearch] = useState('')
  const [auditDecision, setAuditDecision] = useState('ALL')
  const [auditPage, setAuditPage] = useState(1)
  const [auditTotal, setAuditTotal] = useState(0)
  const [auditTotalPages, setAuditTotalPages] = useState(0)
  const [auditEventsLoading, setAuditEventsLoading] = useState(false)
  const [selectedAuditEvent, setSelectedAuditEvent] = useState(null)

  const [approvals, setApprovals] = useState([])
  const [approvalsLoading, setApprovalsLoading] = useState(false)
  const [approvalActionId, setApprovalActionId] = useState(null)
  const [approvalMessage, setApprovalMessage] = useState('')

  // Local reviewer account session
  const [authLoading, setAuthLoading] = useState(true)
  const [reviewer, setReviewer] = useState(null)
  const [csrfToken, setCsrfToken] = useState('')
  const [authError, setAuthError] = useState('')
  const [logoutLoading, setLogoutLoading] = useState(false)
  const [authMode, setAuthMode] = useState('login')
  const [authEmail, setAuthEmail] = useState('')
  const [authPassword, setAuthPassword] = useState('')
  const [authSubmitting, setAuthSubmitting] = useState(false)

  useEffect(() => {
    let active = true

    async function checkReviewerSession() {
      try {
        const response = await fetch(`${API_BASE}/auth/me`, { credentials: 'include' })
        if (!response.ok) {
          if (active) {
            setReviewer(null)
            setCsrfToken('')
          }
          return
        }

        const data = await response.json()
        if (active) {
          setReviewer(data.reviewer)
          setCsrfToken(data.csrf_token || '')
          setAuthError('')
        }
      } catch (error) {
        console.error('Authentication check failed:', error)
        if (active) setAuthError('Cannot reach the KAVACH authentication service. Check that the backend is running.')
      } finally {
        if (active) setAuthLoading(false)
      }
    }

    checkReviewerSession()
    return () => { active = false }
  }, [])

  async function handleAuthSubmit(event) {
    event.preventDefault()
    setAuthSubmitting(true)
    setAuthError('')

    try {
      const response = await fetch(`${API_BASE}/auth/${authMode === 'register' ? 'register' : 'login'}`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: authEmail, password: authPassword }),
      })
      const data = await response.json()
      if (!response.ok) {
        throw new Error(data.detail || `Authentication failed with HTTP ${response.status}`)
      }

      setReviewer(data.reviewer)
      setCsrfToken(data.csrf_token || '')
      setAuthPassword('')
      setAuthError('')
    } catch (error) {
      setAuthError(error.message || 'Unable to authenticate.')
    } finally {
      setAuthSubmitting(false)
    }
  }

  const handleLogout = useCallback(async () => {
    setLogoutLoading(true)
    setAuthError('')
    try {
      const response = await fetch(`${API_BASE}/auth/logout`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'X-Kavach-CSRF': csrfToken },
      })
      if (!response.ok) {
        const result = await response.json().catch(() => ({}))
        throw new Error(result.detail || `Logout failed with HTTP ${response.status}`)
      }
      setReviewer(null)
      setCsrfToken('')
      setApprovals([])
      setOverview(null)
      setActivity([])
      setIncidents([])
    } catch (error) {
      setAuthError(error.message || 'Unable to log out.')
    } finally {
      setLogoutLoading(false)
    }
  }, [csrfToken])


const verifyAudit = useCallback(async () => {
  setAuditLoading(true)

  try {
    const result = await fetchJSON('/api/v1/audit/verify')
    setAudit(result)
  } catch (err) {
    setAudit({
      valid: null,
      reason: 'Unable to connect to the audit verification API.',
    })
  } finally {
    setAuditLoading(false)
  }
}, [])

  const loadAuditEvents = useCallback(async () => {
    setAuditEventsLoading(true)
    try {
      const params = new URLSearchParams({ page: String(auditPage), page_size: '10' })
      if (appliedAuditSearch.trim()) params.set('search', appliedAuditSearch.trim())
      if (auditDecision !== 'ALL') params.set('decision', auditDecision)
      const result = await fetchJSON(`/api/v1/audit/events?${params.toString()}`)
      setAuditEvents(result.events || [])
      setAuditTotal(result.total || 0)
      setAuditTotalPages(result.total_pages || 0)
    } catch (err) {
      console.error('Audit events loading failed:', err)
      setAuditEvents([])
      setAuditTotal(0)
      setAuditTotalPages(0)
    } finally {
      setAuditEventsLoading(false)
    }
  }, [auditPage, appliedAuditSearch, auditDecision])




  const loadDashboard = useCallback(async (background = false) => {
    if (background) setRefreshing(true)
    else setLoading(true)

    try {
      const [overviewData, activityData, incidentData] = await Promise.all([
        fetchJSON('/api/v1/dashboard/overview'),
        fetchJSON('/api/v1/dashboard/activity?limit=100'),
        fetchJSON('/api/v1/dashboard/incidents'),
      ])

      setOverview(overviewData)
      setActivity(activityData.events || [])
      setIncidents(incidentData.incidents || [])
      setLastUpdated(new Date())
      setError('')
    } catch (err) {
      setError(
        `Unable to load dashboard data from ${API_BASE}. ${err.message || 'Check the backend and reviewer session.'}`
      )
    } finally {
      setLoading(false)
      setRefreshing(false)
    }
  }, [])

  const loadApprovals = useCallback(async () => {
    setApprovalsLoading(true)
    try {
      const result = await fetchJSON('/api/v1/approvals?status=PENDING')
      setApprovals(result.approvals || [])
    } catch (err) {
      console.error('Approval queue loading failed:', err)
      setApprovalMessage('Unable to load approval requests. Check the KAVACH Guardrails API.')
    } finally {
      setApprovalsLoading(false)
    }
  }, [])

  const decideApproval = useCallback(async (approvalId, decision) => {
    setApprovalActionId(approvalId)
    setApprovalMessage('')

    try {
      const response = await fetch(
        `${API_BASE}/api/v1/approvals/${approvalId}/decision`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Kavach-CSRF': csrfToken,
          },
          credentials: 'include',
          body: JSON.stringify({ decision }),
        }
      )

      const result = await response.json().catch(() => ({}))

      if (!response.ok) {
        throw new Error(result.detail || `Request failed with HTTP ${response.status}`)
      }

      setApprovalMessage(
        `Request ${decision.toLowerCase()} successfully.`
      )
      await loadApprovals()
      await loadDashboard(true)
    } catch (err) {
      setApprovalMessage(err.message || 'Unable to submit approval decision.')
    } finally {
      setApprovalActionId(null)
    }
  }, [loadApprovals, loadDashboard, csrfToken])

  useEffect(() => {
    if (authLoading || !reviewer) return
    loadApprovals()
    const approvalTimer = window.setInterval(loadApprovals, 5000)
    return () => window.clearInterval(approvalTimer)
  }, [loadApprovals, authLoading, reviewer])

  useEffect(() => {
    if (authLoading || !reviewer) return
    loadDashboard()
    verifyAudit()
    const timer = window.setInterval(() => loadDashboard(true), 5000)
    return () => window.clearInterval(timer)
  }, [loadDashboard, verifyAudit, authLoading, reviewer])

  useEffect(() => {
    if (authLoading || !reviewer) return
    loadAuditEvents()
  }, [loadAuditEvents, authLoading, reviewer])

  const summary = overview?.security_activity || {}
  const decisions = summary.decisions || {}
  const risks = summary.risk_levels || {}
  const totalEvents = summary.total_events || 0
  const allowed = decisions.ALLOW || 0
  const blocked = decisions.BLOCK || 0
  const critical = overview?.critical_incidents || 0

  const riskData = [
    { name: 'LOW', value: risks.LOW || 0, color: '#22c58b' },
    { name: 'HIGH', value: risks.HIGH || 0, color: '#f5a524' },
    { name: 'CRITICAL', value: risks.CRITICAL || 0, color: '#f05268' },
  ]

  const filteredActivity = useMemo(() => {
    if (filter === 'ALL') return activity
    return activity.filter((event) => event.decision === filter)
  }, [activity, filter])

  const chartData = useMemo(() => {
    const chronological = [...activity].reverse()
    return chronological.map((event, index) => ({
      event: index + 1,
      allowed: event.decision === 'ALLOW' ? 1 : 0,
      blocked: event.decision === 'BLOCK' ? 1 : 0,
    }))
  }, [activity])

  const selected = selectedIncident
    ? incidents.find((item) => item.incident_id === selectedIncident) || null
    : null

  if (authLoading) {
    return (
      <div className="app-shell" style={{ minHeight: '100vh', alignItems: 'center', justifyContent: 'center', padding: 24 }}>
        <div className="panel" style={{ width: 'min(440px, 100%)', padding: 32, textAlign: 'center' }}>
          <div className="brand-mark" style={{ margin: '0 auto 18px', width: 52, height: 52 }}><Shield size={26} /></div>
          <h2 style={{ margin: '0 0 8px' }}>KAVACH Guardrails</h2>
          <p style={{ color: 'var(--muted)' }}>Checking reviewer session…</p>
        </div>
      </div>
    )
  }

  if (!reviewer) {
    return (
      <div className="app-shell" style={{ minHeight: '100vh', alignItems: 'center', justifyContent: 'center', padding: 24 }}>
        <section className="panel" style={{ width: 'min(460px, 100%)', padding: 36, textAlign: 'center', border: '1px solid var(--border)' }}>
          <div className="brand-mark" style={{ margin: '0 auto 20px', width: 58, height: 58 }}><Shield size={29} /></div>
          <div className="eyebrow" style={{ justifyContent: 'center' }}><span className="eyebrow-line" /> SECURE REVIEWER ACCESS</div>
          <h1 style={{ margin: '14px 0 8px', fontSize: 30 }}>KAVACH<span style={{ color: 'var(--red)' }}>.</span></h1>
          <p style={{ color: 'var(--muted)', lineHeight: 1.6, marginBottom: 26 }}>
            {authMode === 'register'
              ? 'Create a local account with your email address and password.'
              : 'Sign in with your email address and password.'}
          </p>
          {authError && <div className="error-banner" role="alert" style={{ textAlign: 'left', marginBottom: 18 }}>{authError}</div>}
          <form onSubmit={handleAuthSubmit} style={{ textAlign: 'left' }}>
            <label htmlFor="auth-email" style={{ display: 'block', color: 'var(--muted)', fontSize: 13, marginBottom: 14 }}>
              Email address
              <input
                id="auth-email"
                type="email"
                autoComplete="email"
                required
                maxLength={254}
                value={authEmail}
                onChange={(event) => setAuthEmail(event.target.value)}
                style={{ display: 'block', width: '100%', marginTop: 7, padding: 12, border: '1px solid var(--border)', borderRadius: 8, background: '#0b111b', color: 'var(--text)' }}
              />
            </label>
            <label htmlFor="auth-password" style={{ display: 'block', color: 'var(--muted)', fontSize: 13, marginBottom: 18 }}>
              Password
              <input
                id="auth-password"
                type="password"
                autoComplete={authMode === 'register' ? 'new-password' : 'current-password'}
                required
                minLength={authMode === 'register' ? 12 : undefined}
                maxLength={128}
                value={authPassword}
                onChange={(event) => setAuthPassword(event.target.value)}
                style={{ display: 'block', width: '100%', marginTop: 7, padding: 12, border: '1px solid var(--border)', borderRadius: 8, background: '#0b111b', color: 'var(--text)' }}
              />
            </label>
            <button type="submit" className="refresh-button" disabled={authSubmitting} style={{ width: '100%', justifyContent: 'center', padding: 12 }}>
              {authSubmitting ? 'Please wait…' : authMode === 'register' ? 'Create account' : 'Sign in'}
            </button>
          </form>
          <p style={{ color: 'var(--muted)', fontSize: 12, lineHeight: 1.5, marginTop: 18 }}>
            {authMode === 'register'
              ? 'Anyone can create an account. Every account can access reviewer data and approve pending actions.'
              : 'New here? Anyone can create an account and receive reviewer access.'}
          </p>
          <button
            type="button"
            className="refresh-button"
            style={{ margin: '8px auto 0' }}
            onClick={() => {
              setAuthMode(authMode === 'register' ? 'login' : 'register')
              setAuthError('')
            }}
          >
            {authMode === 'register' ? 'Already have an account? Sign in' : 'Create a new account'}
          </button>
        </section>
      </div>
    )
  }

  return (
    <div className="app-shell">
      <aside className={`sidebar ${sidebarOpen ? 'sidebar-open' : ''}`}>
        <div className="brand">
          <div className="brand-mark"><Shield size={23} /></div>
          <div>
            <div className="brand-name">KAVACH<span>.</span></div>
            <div className="brand-subtitle">AI SECURITY PLATFORM</div>
          </div>
          <button className="mobile-close" onClick={() => setSidebarOpen(false)} aria-label="Close menu">
            <X size={19} />
          </button>
        </div>

        <div className="side-section-label">WORKSPACE</div>
        <nav className="side-nav">
          <a className="nav-link active" href="#overview" onClick={() => setSidebarOpen(false)}>
            <LayoutDashboard size={18} /> Overview
          </a>
          <a className="nav-link" href="#activity" onClick={() => setSidebarOpen(false)}>
            <Activity size={18} /> Activity Monitor
          </a>
          <a className="nav-link" href="#incidents" onClick={() => setSidebarOpen(false)}>
            <ShieldAlert size={18} /> Incidents
            {critical > 0 && <span className="nav-count">{critical}</span>}
          </a>
          <a className="nav-link" href="#analytics" onClick={() => setSidebarOpen(false)}>
            <Fingerprint size={18} /> Risk Analytics
          </a>
          <a className="nav-link" href="#audit-explorer" onClick={() => setSidebarOpen(false)}>
            <Fingerprint size={18} /> Audit Explorer
          </a>
        </nav>

        <div className="side-section-label">SYSTEM</div>
        <div className="system-status">
          <span className="status-dot" />
          <div>
            <strong>Gateway monitoring</strong>
            <small>Polling every 5 seconds</small>
          </div>
        </div>

        <div className="sidebar-bottom">
          <div className="sidebar-user-icon"><LockKeyhole size={17} /></div>
          <div>
            <strong>KAVACH GUARDRAILS</strong>
            <small>Security operations</small>
          </div>
          <span className="version-tag">M4</span>
        </div>
      </aside>

      {sidebarOpen && <button className="sidebar-backdrop" onClick={() => setSidebarOpen(false)} aria-label="Close navigation" />}

      <main className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button className="menu-button" onClick={() => setSidebarOpen(true)} aria-label="Open menu">
              <Menu size={21} />
            </button>
            <div>
              <div className="breadcrumb">KAVACH <ChevronRight size={13} /> SECURITY CENTER</div>
              <div className="page-heading">Security Operations Center</div>
            </div>
          </div>
          <div className="topbar-right">
            <div className="live-indicator"><span className="status-dot" /> LIVE MONITORING</div>
            <span style={{ color: 'var(--muted)', fontSize: 12 }} title={reviewer.email}>{reviewer.name || reviewer.email}</span>
            <button className="refresh-button" onClick={handleLogout} disabled={logoutLoading}>
              {logoutLoading ? 'Signing out…' : 'Sign out'}
            </button>
            <button className={`refresh-button ${refreshing ? 'spinning' : ''}`} onClick={() => loadDashboard(true)} title="Refresh dashboard">
              <RefreshCw size={17} />
              <span>Refresh</span>
            </button>
            <button className="notification-button" title="Security notifications">
              <Bell size={18} />
              {critical > 0 && <i />}
            </button>
          </div>
        </header>

        <div className="page-content" id="overview">
          {error && (
            <div className="error-banner">
              <AlertTriangle size={18} />
              <span>{error}</span>
              <button onClick={() => loadDashboard(true)}>Retry</button>
            </div>
          )}

          <section className="welcome-row">
            <div>
              <div className="eyebrow"><span className="eyebrow-line" /> THREAT DEFENSE OVERVIEW</div>
              <h1>Security at a glance<span>.</span></h1>
              <p>Monitor AI agent activity, detect threats, and investigate security incidents.</p>
            </div>
            <div className="updated-label">
              <Clock3 size={14} />
              {lastUpdated ? `Updated ${formatTime(lastUpdated)}` : 'Waiting for data'}
            </div>
          </section>

          <section className="metrics-grid">
            <MetricCard title="Total events" value={totalEvents} subtitle="Recorded tool calls" icon={Activity} tone="blue" />
            <MetricCard title="Allowed actions" value={allowed} subtitle="Passed security policies" icon={ShieldCheck} tone="green" />
            <MetricCard title="Blocked actions" value={blocked} subtitle="Denied by security gateway" icon={ShieldAlert} tone="red" />
            <MetricCard title="Critical incidents" value={critical} subtitle={`${overview?.open_incidents || 0} open incidents`} icon={AlertTriangle} tone="orange" />

          </section>

          <section className="panel approval-panel" id="approvals">
            <div className="panel-heading">
              <div>
                <div className="panel-kicker">HUMAN-IN-THE-LOOP SECURITY</div>
                <h2>
                  Approval Queue
                  <span className="heading-count">{approvals.length}</span>
                </h2>
              </div>
              <button
                className="refresh-button"
                onClick={loadApprovals}
                disabled={approvalsLoading}
              >
                <RefreshCw size={15} className={approvalsLoading ? 'spinning' : ''} />
                Refresh
              </button>
            </div>

            <p className="approval-description">
              Sensitive actions are held until a reviewer makes a decision.
              Pending requests expire automatically.
            </p>

            {approvalMessage && (
              <div className="approval-message" role="status">
                {approvalMessage}
              </div>
            )}

            {approvals.length > 0 ? (
              <div className="approval-list">
                {approvals.map((approval) => (
                  <article className="approval-card" key={approval.approval_id}>
                    <div className="approval-card-top">
                      <div>
                        <span className="approval-tool-icon">
                          <ShieldAlert size={18} />
                        </span>
                        <strong>{approval.tool_name}</strong>
                      </div>
                      <span className="approval-pending">PENDING REVIEW</span>
                    </div>

                    <div className="approval-meta">
                      <div>
                        <span>Requested by</span>
                        <strong>{approval.actor}</strong>
                      </div>
                      <div>
                        <span>Task ID</span>
                        <code>{approval.task_id}</code>
                      </div>
                      <div>
                        <span>Requested at</span>
                        <strong>{formatDate(approval.created_at)}</strong>
                      </div>
                      <div>
                        <span>Expires at</span>
                        <strong>{formatDate(approval.expires_at)}</strong>
                      </div>
                    </div>

                    <div className="approval-arguments">
                      <span>PROPOSED ACTION DETAILS</span>
                      <pre>{JSON.stringify(approval.arguments || {}, null, 2)}</pre>
                    </div>

                    <div className="approval-actions">
                      <button
                        className="approval-reject"
                        disabled={approvalActionId === approval.approval_id}
                        onClick={() => decideApproval(approval.approval_id, 'REJECTED')}
                      >
                        <XCircle size={15} />
                        Reject
                      </button>
                      <button
                        className="approval-accept"
                        disabled={approvalActionId === approval.approval_id}
                        onClick={() => decideApproval(approval.approval_id, 'APPROVED')}
                      >
                        <CheckCircle2 size={15} />
                        {approvalActionId === approval.approval_id ? 'Submitting...' : 'Approve'}
                      </button>
                    </div>
                  </article>
                ))}
              </div>
            ) : (
              <EmptyState
                icon={ShieldCheck}
                title="No pending approvals"
                message="The queue is clear. Sensitive actions requiring human review will appear here."
              />
            )}

            <div className="approval-footer">
              <span><span className="status-dot" /> LIVE QUEUE</span>
              <span>Auto-refresh: 5 seconds</span>
              <span>Reviewer: {reviewer.email}</span>
            </div>
          </section>

          <section className="panel audit-panel">
  <div className="panel-heading">
    <div>
      <div className="panel-kicker">FORENSIC SECURITY</div>
      <h2>Audit Integrity Verification</h2>
    </div>

    <span className={`risk-badge ${
      audit?.valid === true
        ? 'low'
        : audit?.valid === false
          ? 'critical'
          : 'high'
    }`}>
      {audit?.valid === true
        ? 'VERIFIED'
        : audit?.valid === false
          ? 'TAMPERING DETECTED'
          : 'NOT VERIFIED'}
    </span>
  </div>

  <div className="audit-details">
    <div>
      <span>Integrity status</span>
      <strong>
        {audit?.valid === true
          ? 'Hash chain valid'
          : audit?.valid === false
            ? 'Integrity check failed'
            : audit?.valid === null
              ? 'Verification unavailable'
              : 'Checking...'}
      </strong>
    </div>

    <div>
      <span>Events verified</span>
      <strong>{audit?.checked_events ?? '—'}</strong>
    </div>

    <div>
      <span>Failed event ID</span>
      <strong>{audit?.failed_event_id || 'None'}</strong>
    </div>
  </div>

  <p className="audit-message">
    {audit?.reason || 'Verifying audit hash chain...'}
  </p>

  <button
    className="refresh-button"
    onClick={verifyAudit}
    disabled={auditLoading}
  >
    <RefreshCw size={15} className={auditLoading ? 'spinning' : ''} />
    {auditLoading ? 'Verifying...' : 'Verify Now'}
  </button>
</section>
          <section className="content-grid" id="analytics">
            <article className="panel activity-chart-panel">
              <div className="panel-heading">
                <div>
                  <div className="panel-kicker">SECURITY TELEMETRY</div>
                  <h2>Gateway activity</h2>
                </div>
                <span className="panel-live"><span className="status-dot" /> LIVE</span>
              </div>
              <div className="chart-legend">
                <span><i className="legend-dot green" /> Allowed</span>
                <span><i className="legend-dot red" /> Blocked</span>
              </div>
              {chartData.length > 0 ? (
                <div className="activity-chart">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={chartData}>
                      <defs>
                        <linearGradient id="allowedFill" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stopColor="#22c58b" stopOpacity={0.24} />
                          <stop offset="100%" stopColor="#22c58b" stopOpacity={0} />
                        </linearGradient>
                        <linearGradient id="blockedFill" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stopColor="#f05268" stopOpacity={0.2} />
                          <stop offset="100%" stopColor="#f05268" stopOpacity={0} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid stroke="#222b3a" strokeDasharray="3 5" vertical={false} />
                      <XAxis dataKey="event" stroke="#758198" tickLine={false} axisLine={false} tick={{ fontSize: 11 }} />
                      <YAxis stroke="#758198" tickLine={false} axisLine={false} allowDecimals={false} tick={{ fontSize: 11 }} />
                      <Tooltip
                        contentStyle={{ background: '#111927', border: '1px solid #2b3547', borderRadius: 9, color: '#edf2fa' }}
                        labelFormatter={(value) => `Event ${value}`}
                      />
                      <Area type="monotone" dataKey="allowed" name="Allowed" stroke="#22c58b" fill="url(#allowedFill)" strokeWidth={2} />
                      <Area type="monotone" dataKey="blocked" name="Blocked" stroke="#f05268" fill="url(#blockedFill)" strokeWidth={2} />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <EmptyState title="No activity recorded" message="Tool-call events will appear here when the gateway receives requests." />
              )}
              <div className="chart-footnote"><Zap size={13} /> Based on the latest {activity.length} recorded events</div>
            </article>

            <article className="panel risk-panel">
              <div className="panel-heading">
                <div>
                  <div className="panel-kicker">THREAT CLASSIFICATION</div>
                  <h2>Risk distribution</h2>
                </div>
                <span className="small-muted">All events</span>
              </div>
              {totalEvents > 0 ? (
                <>
                  <div className="risk-chart-wrap">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie data={riskData} dataKey="value" nameKey="name" innerRadius={65} outerRadius={91} paddingAngle={4} stroke="none">
                          {riskData.map((entry) => <Cell key={entry.name} fill={entry.color} />)}
                        </Pie>
                        <Tooltip
                          contentStyle={{ background: '#111927', border: '1px solid #2b3547', borderRadius: 9, color: '#edf2fa' }}
                        />
                      </PieChart>
                    </ResponsiveContainer>
                    <div className="risk-center">
                      <strong>{totalEvents}</strong>
                      <span>EVENTS</span>
                    </div>
                  </div>
                  <div className="risk-legend">
                    {riskData.map((item) => (
                      <div className="risk-legend-row" key={item.name}>
                        <span><i style={{ background: item.color }} />{item.name}</span>
                        <strong>{item.value}</strong>
                      </div>
                    ))}
                  </div>
                </>
              ) : (
                <EmptyState icon={ShieldCheck} title="No risk data yet" message="Risk classifications will appear after tool calls." />
              )}
            </article>
          </section>

          <section className="panel incidents-panel" id="incidents">
            <div className="panel-heading">
              <div>
                <div className="panel-kicker">THREAT RESPONSE</div>
                <h2>Security incidents <span className="heading-count">{incidents.length}</span></h2>
              </div>
              <span className="small-muted">Correlated by task</span>
            </div>
            {incidents.length > 0 ? (
              <div className="incident-list">
                {incidents.map((incident) => (
                  <button
                    className={`incident-row ${selectedIncident === incident.incident_id ? 'selected' : ''}`}
                    key={incident.incident_id}
                    onClick={() => setSelectedIncident(
                      selectedIncident === incident.incident_id ? null : incident.incident_id
                    )}
                  >
                    <span className="incident-icon"><ShieldAlert size={18} /></span>
                    <span className="incident-main">
                      <strong>{incident.tools_involved?.join(' + ') || 'Security event'}</strong>
                      <small>{incident.event_count} blocked events · {incident.actor}</small>
                    </span>
                    <span className="incident-time">{formatTime(incident.last_seen)}</span>
                    <RiskBadge level={incident.risk_level} />
                    <ChevronRight className="incident-chevron" size={17} />
                  </button>
                ))}
              </div>
            ) : (
              <EmptyState icon={ShieldCheck} title="No correlated incidents" message="Blocked high-risk events will be grouped here for investigation." />
            )}

            {selected && (
              <div className="incident-detail">
                <div className="detail-heading">
                  <div>
                    <div className="panel-kicker">INCIDENT INVESTIGATION</div>
                    <h3>Incident details</h3>
                  </div>
                  <RiskBadge level={selected.risk_level} />
                </div>
                <div className="detail-meta">
                  <span>Incident ID</span><code>{selected.incident_id}</code>
                  <span>Task ID</span><code>{selected.task_id}</code>
                  <span>First seen</span><strong>{formatDate(selected.first_seen)}</strong>
                  <span>Last seen</span><strong>{formatDate(selected.last_seen)}</strong>
                  <span>Status</span><strong>{selected.status}</strong>
                </div>
                <h4>Event timeline</h4>
                {(selected.events || []).map((event) => (
                  <div className="timeline-event" key={event.trace_id}>
                    <span className="timeline-marker" />
                    <div>
                      <strong>{event.tool_name}</strong>
                      <small>{event.reason}</small>
                      <small>{formatDate(event.timestamp)}</small>
                    </div>
                    <RiskBadge level={event.risk_level} />
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="panel audit-explorer-panel" id="audit-explorer">
            <div className="panel-heading">
              <div>
                <div className="panel-kicker">FORENSIC INVESTIGATION</div>
                <h2>Audit Event Explorer <span className="heading-count">{auditTotal}</span></h2>
              </div>
              <button className="refresh-button" onClick={loadAuditEvents} disabled={auditEventsLoading}>
                <RefreshCw size={15} className={auditEventsLoading ? 'spinning' : ''} />
                Refresh
              </button>
            </div>

            <div className="audit-explorer-controls">
              <form className="audit-search" onSubmit={(event) => {
                event.preventDefault()
                setAuditPage(1)
                setAppliedAuditSearch(auditSearch)
              }}>
                <Search size={17} />
                <input
                  value={auditSearch}
                  onChange={(event) => setAuditSearch(event.target.value)}
                  placeholder="Search actor, action, reason, or event ID..."
                  aria-label="Search audit events"
                />
                <button type="submit">Search</button>
              </form>
              <label className="audit-decision-filter">
                <Filter size={16} />
                <select value={auditDecision} onChange={(event) => {
                  setAuditDecision(event.target.value)
                  setAuditPage(1)
                }} aria-label="Filter by decision">
                  <option value="ALL">All decisions</option>
                  <option value="ALLOW">Allowed</option>
                  <option value="BLOCK">Blocked</option>
                </select>
              </label>
            </div>

            <div className="table-wrap">
              <table className="activity-table audit-events-table">
                <thead>
                  <tr>
                    <th>EVENT ID</th>
                    <th>ACTOR</th>
                    <th>ACTION</th>
                    <th>DECISION</th>
                    <th>EVENT TIME</th>
                    <th>DETAILS</th>
                  </tr>
                </thead>
                <tbody>
                 
{auditEvents.map((event) => (
  <Fragment key={event.id}>
    <tr>
      <td>
        <code>{event.id.slice(0, 8)}...</code>
      </td>
      <td>{event.actor}</td>
      <td>
        <strong>{event.action}</strong>
        <small className="reason-text">{event.event_type}</small>
      </td>
      <td>
        <DecisionBadge decision={event.decision} />
      </td>
      <td className="timestamp-cell">
        {formatDate(event.created_at)}
      </td>
      <td>
        <button
          className="audit-view-button"
          onClick={() =>
            setSelectedAuditEvent(
              selectedAuditEvent?.id === event.id ? null : event
            )
          }
        >
          <Eye size={15} />
          {selectedAuditEvent?.id === event.id ? 'Hide' : 'Inspect'}
        </button>
      </td>
    </tr>

    {selectedAuditEvent?.id === event.id && (
      <tr className="audit-expanded-row">
        <td colSpan={6}>
          <div className="audit-expanded-content">
            <h3>Audit Event Details</h3>

            <div className="audit-expanded-grid">
              <div>
                <span>Full Event ID</span>
                <code>{event.id}</code>
              </div>

              <div>
                <span>Event Type</span>
                <strong>{event.event_type}</strong>
              </div>

              <div>
                <span>Actor</span>
                <strong>{event.actor}</strong>
              </div>

              <div>
                <span>Action</span>
                <strong>{event.action}</strong>
              </div>

              <div>
                <span>Decision</span>
                <DecisionBadge decision={event.decision} />
              </div>

              <div>
                <span>Timestamp</span>
                <strong>{formatDate(event.created_at)}</strong>
              </div>

              <div className="audit-reason">
                <span>Security Reason</span>
                <p>{event.reason}</p>
              </div>

              <div className="audit-hash">
                <span>Previous Hash</span>
                <code>{event.previous_hash || 'Not available'}</code>
              </div>

              <div className="audit-hash">
                <span>Event Hash</span>
                <code>{event.event_hash || 'Not available'}</code>
              </div>
            </div>
          </div>
        </td>
      </tr>
    )}
  </Fragment>
))}
 
</tbody>
              </table>
              {!auditEventsLoading && auditEvents.length === 0 && (
                <EmptyState icon={Search} title="No audit events found" message="Try a different search term or decision filter." />
              )}
              {auditEventsLoading && <div className="audit-loading">Loading audit events…</div>}
            </div>

            {selectedAuditEvent && (
              <div className="audit-event-detail">
                <div className="detail-heading">
                  <div>
                    <div className="panel-kicker">EVENT FORENSICS</div>
                    <h3>Audit event details</h3>
                  </div>
                  <button className="audit-view-button" onClick={() => setSelectedAuditEvent(null)}><X size={15} /> Close</button>
                </div>
                <div className="audit-event-meta">
                  <span>Event ID</span><code>{selectedAuditEvent.id}</code>
                  <span>Event type</span><strong>{selectedAuditEvent.event_type}</strong>
                  <span>Actor</span><strong>{selectedAuditEvent.actor}</strong>
                  <span>Action</span><strong>{selectedAuditEvent.action}</strong>
                  <span>Decision</span><strong><DecisionBadge decision={selectedAuditEvent.decision} /></strong>
                  <span>Timestamp</span><strong>{formatDate(selectedAuditEvent.created_at)}</strong>
                  <span>Reason</span><p>{selectedAuditEvent.reason}</p>
                  <span>Previous hash</span><code>{selectedAuditEvent.previous_hash || 'Not available'}</code>
                  <span>Event hash</span><code>{selectedAuditEvent.event_hash || 'Not available'}</code>
                </div>
              </div>
            )}

            <div className="audit-pagination">
              <span>Showing {auditEvents.length} of {auditTotal} events · Page {auditPage} of {Math.max(auditTotalPages, 1)}</span>
              <div>
                <button className="refresh-button" disabled={auditPage <= 1 || auditEventsLoading} onClick={() => {
                  setAuditPage((page) => Math.max(1, page - 1))
                  setSelectedAuditEvent(null)
                }}><ChevronLeft size={15} /> Previous</button>
                <button className="refresh-button" disabled={auditPage >= auditTotalPages || auditEventsLoading} onClick={() => {
                  setAuditPage((page) => Math.min(auditTotalPages, page + 1))
                  setSelectedAuditEvent(null)
                }}>Next <ChevronRight size={15} /></button>
              </div>
            </div>
          </section>

          <section className="panel activity-panel" id="activity">
            <div className="panel-heading activity-heading">
              <div>
                <div className="panel-kicker">RUNTIME TRACE</div>
                <h2>Recent tool activity</h2>
              </div>
              <div className="activity-controls">
                <div className="filter-tabs">
                  {['ALL', 'ALLOW', 'BLOCK'].map((value) => (
                    <button
                      key={value}
                      className={filter === value ? 'filter-active' : ''}
                      onClick={() => setFilter(value)}
                    >
                      {value === 'ALL' ? 'All' : value === 'ALLOW' ? 'Allowed' : 'Blocked'}
                    </button>
                  ))}
                </div>
              </div>
            </div>
            <div className="table-wrap">
              <table className="activity-table">
                <thead>
                  <tr>
                    <th>TOOL / ACTION</th>
                    <th>ACTOR</th>
                    <th>DECISION</th>
                    <th>RISK</th>
                    <th>TIMESTAMP</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredActivity.map((event) => (
                    <tr key={event.trace_id}>
                      <td>
                        <div className="tool-cell"><Terminal size={15} /><strong>{event.tool_name}</strong></div>
                        <small className="reason-text">{event.reason}</small>
                      </td>
                      <td>{event.actor}</td>
                      <td><DecisionBadge decision={event.decision} /></td>
                      <td><RiskBadge level={event.risk_level} /></td>
                      <td className="timestamp-cell">{formatTime(event.timestamp)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {filteredActivity.length === 0 && (
                <EmptyState title="No matching events" message="Try another filter or send a tool call to the gateway." />
              )}
            </div>
            <div className="table-footer">
              Showing {filteredActivity.length} of {activity.length} recent events
              <span>Auto-refresh: 5 seconds</span>
            </div>
          </section>

          <footer className="footer">
            <div><Shield size={14} /> KAVACH GUARDRAILS <span>AI EXECUTION GUARDRAILS & INSPECTION SYSTEM</span></div>
            <div><span className="status-dot" /> API monitoring {error ? 'disconnected' : 'enabled'}</div>
            <div>SECURITY OPERATIONS CENTER · M4</div>
          </footer>
        </div>
      </main>

      {loading && (
        <div className="loading-indicator">
          <RefreshCw size={14} className="spinning" /> Connecting to KAVACH Guardrails...
        </div>
      )}
    </div>
  )
}

export default App
