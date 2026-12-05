import React, { useEffect, useMemo, useState } from 'react';
import { AlertCircle, ArrowUpRight, Loader2 } from 'lucide-react';
import { Link, useNavigate } from 'react-router-dom';
import apiClient from '../services/apiClient';
import { Alert, AlertPage as AlertPageData, ApiSuccess } from '../types/api';

const filters = ['all', 'new', 'open', 'investigating', 'resolved', 'false_positive'] as const;
type StatusFilter = typeof filters[number];

const AlertsPage: React.FC = () => {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [total, setTotal] = useState(0);
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [isLoading, setIsLoading] = useState(true);
  const [creatingId, setCreatingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  useEffect(() => {
    const fetchAlerts = async () => {
      setIsLoading(true);
      setError(null);
      try {
        const response = await apiClient.get<ApiSuccess<AlertPageData>>('/alerts', {
          params: { limit: 100 },
        });
        setAlerts(response.data.data.items);
        setTotal(response.data.data.total);
      } catch (requestError) {
        console.error('Failed to fetch alerts', requestError);
        setError('Alerts could not be loaded. Check your connection and try again.');
      } finally {
        setIsLoading(false);
      }
    };

    void fetchAlerts();
  }, []);

  const filteredAlerts = useMemo(
    () => statusFilter === 'all' ? alerts : alerts.filter((item) => item.status === statusFilter),
    [alerts, statusFilter],
  );

  const createIncident = async (alertId: string) => {
    setCreatingId(alertId);
    setError(null);
    try {
      const response = await apiClient.post<ApiSuccess<{ id: string }>>('/incidents', { alert_id: alertId });
      navigate(`/incidents/${response.data.data.id}`);
    } catch (requestError) {
      console.error('Failed to create incident', requestError);
      setError('The incident could not be created. Please try again.');
    } finally {
      setCreatingId(null);
    }
  };

  return (
    <div className="dashboard-page">
      <section className="dashboard-heading">
        <div>
          <span className="eyebrow">Incident response</span>
          <h1>Alert triage</h1>
          <p>Review detections and promote active alerts into managed incidents.</p>
        </div>
        <span className="connection-indicator">
          <AlertCircle size={14} aria-hidden="true" />
          {total.toLocaleString()} total alerts
        </span>
      </section>

      {error && <div className="dashboard-error" role="alert">{error}</div>}

      <div className="filter-tabs" role="group" aria-label="Filter alerts by status">
        {filters.map((filter) => (
          <button
            type="button"
            key={filter}
            className={`filter-tab${statusFilter === filter ? ' is-selected' : ''}`}
            aria-pressed={statusFilter === filter}
            onClick={() => setStatusFilter(filter)}
          >
            {filter.replace(/_/g, ' ')}
          </button>
        ))}
      </div>

      <section className="panel alerts-panel" aria-label="Alert triage results">
        {isLoading ? (
          <div className="empty-state"><Loader2 size={20} className="animate-spin" />Loading alerts…</div>
        ) : filteredAlerts.length === 0 ? (
          <div className="empty-state">
            <div>
              <span className="empty-state-icon"><AlertCircle size={18} aria-hidden="true" /></span>
              <strong>{statusFilter === 'all' ? 'No alerts yet' : `No ${statusFilter.replace(/_/g, ' ')} alerts`}</strong>
              <span>Detections that need review will appear here.</span>
            </div>
          </div>
        ) : (
          <div className="alert-table-wrap">
            <table className="alert-table">
              <thead>
                <tr>
                  <th scope="col">Alert</th>
                  <th scope="col">Severity</th>
                  <th scope="col">Status</th>
                  <th scope="col">Source</th>
                  <th scope="col">Last seen</th>
                  <th scope="col"><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                {filteredAlerts.map((item) => (
                  <tr key={item.id}>
                    <td>
                      <div className="alert-title" title={item.title}>{item.title}</div>
                      <div className="alert-id">#{item.id.slice(0, 8)}</div>
                    </td>
                    <td><span className={`severity-badge badge-${item.severity}`}>{item.severity}</span></td>
                    <td><span className="alert-status">{item.status.replace(/_/g, ' ')}</span></td>
                    <td>{item.source_ip || '—'}</td>
                    <td>{item.last_seen ? new Date(item.last_seen).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '—'}</td>
                    <td className="alert-action-cell">
                      <button
                        type="button"
                        className="alert-action"
                        disabled={creatingId !== null}
                        onClick={() => void createIncident(item.id)}
                      >
                        {creatingId === item.id ? 'Creating…' : 'Create incident'}
                        {creatingId !== item.id && <ArrowUpRight size={13} aria-hidden="true" />}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <Link to="/dashboard" className="text-link" style={{ justifySelf: 'start' }}>
        Return to overview <ArrowUpRight size={14} aria-hidden="true" />
      </Link>
    </div>
  );
};

export default AlertsPage;
