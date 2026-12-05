import React, { useEffect, useState } from 'react';
import { Activity, AlertTriangle, FileSearch, FolderKanban } from 'lucide-react';
import apiClient from '../services/apiClient';
import { ApiSuccess, DashboardSummary, TrendPoint } from '../types/api';
import TrendChart from '../components/dashboard/TrendChart';
import RecentAlerts from '../components/dashboard/RecentAlerts';

type ConnectionState = 'checking' | 'online' | 'offline';

const Dashboard: React.FC = () => {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [trends, setTrends] = useState<TrendPoint[]>([]);
  const [connection, setConnection] = useState<ConnectionState>('checking');
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [syncedAt, setSyncedAt] = useState<Date | null>(null);

  useEffect(() => {
    const fetchData = async () => {
      try {
        const [summaryResponse, trendsResponse] = await Promise.all([
          apiClient.get<ApiSuccess<DashboardSummary>>('/dashboard/summary'),
          apiClient.get<ApiSuccess<TrendPoint[]>>('/dashboard/trends'),
        ]);
        setSummary(summaryResponse.data.data);
        setTrends(trendsResponse.data.data);
        setConnection('online');
        setSyncedAt(new Date());
        setError(null);
      } catch (requestError) {
        console.error('Failed to fetch dashboard data', requestError);
        setConnection('offline');
        setError('Dashboard data could not be loaded. Check your connection and try again.');
      } finally {
        setIsLoading(false);
      }
    };

    void fetchData();
  }, []);

  const severityDistribution = summary?.severity_distribution;
  const severityTotal = severityDistribution
    ? Object.values(severityDistribution).reduce((total, count) => total + count, 0)
    : 0;

  return (
    <div className="dashboard-page">
      <section className="dashboard-heading">
        <div>
          <span className="eyebrow">Security operations center</span>
          <h1>Threat overview</h1>
          <p>Security posture and activity across your environment.</p>
        </div>
        <div style={{ display: 'grid', justifyItems: 'end', gap: 9 }}>
          <span className="connection-indicator">
            <span className={`status-dot ${connection}`} />
            {connection === 'checking' ? 'Connecting' : connection === 'online' ? 'API connected' : 'Connection issue'}
          </span>
          {syncedAt && (
            <span className="sync-meta">
              <Activity size={12} aria-hidden="true" />
              Updated {syncedAt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
            </span>
          )}
        </div>
      </section>

      {error && <div className="dashboard-error" role="alert">{error}</div>}

      <section className="metric-grid" aria-label="Security metrics">
        <MetricCard
          title="Total logs"
          value={summary?.total_logs ?? 0}
          detail="Events ingested"
          icon={<FileSearch size={18} />}
          color="metric-logs"
          isLoading={isLoading}
        />
        <MetricCard
          title="Active alerts"
          value={summary?.active_alerts ?? 0}
          detail="Requiring attention"
          icon={<Activity size={18} />}
          color="metric-active"
          isLoading={isLoading}
        />
        <MetricCard
          title="Critical alerts"
          value={summary?.critical_alerts ?? 0}
          detail="Unresolved critical"
          icon={<AlertTriangle size={18} />}
          color="metric-critical"
          isLoading={isLoading}
        />
        <MetricCard
          title="Open incidents"
          value={summary?.open_incidents ?? 0}
          detail="In progress"
          icon={<FolderKanban size={18} />}
          color="metric-incidents"
          isLoading={isLoading}
        />
      </section>

      <section className="dashboard-grid">
        <TrendChart data={trends} isLoading={isLoading} />
        <div className="panel">
          <div className="panel-heading">
            <div>
              <h2 className="panel-title">Alert severity</h2>
              <p className="panel-subtitle">Distribution across recorded alerts</p>
            </div>
          </div>
          <div className="severity-list">
            {(['critical', 'high', 'medium', 'low'] as const).map((severity) => {
              const count = severityDistribution?.[severity] ?? 0;
              const percent = severityTotal ? (count / severityTotal) * 100 : 0;
              return (
                <div className="severity-row" key={severity}>
                  <div className="severity-meta">
                    <span className="severity-name">
                      <span className={`severity-dot severity-${severity}`} />
                      {severity[0].toUpperCase() + severity.slice(1)}
                    </span>
                    <span className="severity-count">{isLoading ? '—' : count.toLocaleString()}</span>
                  </div>
                  <div
                    className="severity-track"
                    role="progressbar"
                    aria-label={`${severity} alerts`}
                    aria-valuemin={0}
                    aria-valuemax={severityTotal || 1}
                    aria-valuenow={count}
                  >
                    <div className={`severity-fill severity-${severity}`} style={{ width: `${percent}%` }} />
                  </div>
                </div>
              );
            })}
            <div className="severity-total">
              <span>Total alerts</span>
              <strong>{isLoading ? '—' : severityTotal.toLocaleString()}</strong>
            </div>
          </div>
        </div>
      </section>

      <RecentAlerts alerts={summary?.recent_alerts ?? []} isLoading={isLoading} />
    </div>
  );
};

interface MetricCardProps {
  title: string;
  value: number;
  detail: string;
  icon: React.ReactNode;
  color: string;
  isLoading: boolean;
}

const MetricCard: React.FC<MetricCardProps> = ({ title, value, detail, icon, color, isLoading }) => (
  <article className={`metric-card ${color}`}>
    <div className="metric-topline">
      <span className="metric-icon" aria-hidden="true">{icon}</span>
    </div>
    <p className="metric-label">{title}</p>
    <div className="metric-footer">
      <strong className="metric-value">{isLoading ? '—' : value.toLocaleString()}</strong>
      <span>{detail}</span>
    </div>
  </article>
);

export default Dashboard;
