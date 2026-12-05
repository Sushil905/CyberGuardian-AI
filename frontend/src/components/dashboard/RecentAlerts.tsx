import React from 'react';
import { ArrowUpRight, ShieldCheck } from 'lucide-react';
import { Link } from 'react-router-dom';
import { DashboardAlert } from '../../types/api';

interface RecentAlertsProps {
  alerts: DashboardAlert[];
  isLoading: boolean;
}

const RecentAlerts: React.FC<RecentAlertsProps> = ({ alerts, isLoading }) => (
  <section className="panel alerts-panel">
    <div className="panel-heading">
      <div>
        <h2 className="panel-title">Recent alerts</h2>
        <p className="panel-subtitle">Latest security events requiring review</p>
      </div>
      <Link to="/alerts" className="text-link">
        View all <ArrowUpRight size={14} aria-hidden="true" />
      </Link>
    </div>
    {isLoading ? (
      <div className="empty-state">Loading alerts…</div>
    ) : alerts.length === 0 ? (
      <div className="empty-state">
        <div>
          <span className="empty-state-icon"><ShieldCheck size={18} aria-hidden="true" /></span>
          <strong>No alerts to review</strong>
          <span>New detections will appear here as they are generated.</span>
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
              <th scope="col">First reported</th>
            </tr>
          </thead>
          <tbody>
            {alerts.map((alert) => (
              <tr key={alert.id}>
                <td className="alert-title" title={alert.title}>{alert.title}</td>
                <td>
                  <span className={`severity-badge badge-${alert.severity.toLowerCase()}`}>
                    {alert.severity}
                  </span>
                </td>
                <td>
                  <span className="alert-status">{alert.status.replace(/_/g, ' ')}</span>
                </td>
                <td>{new Date(alert.created_at).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    )}
  </section>
);

export default RecentAlerts;
