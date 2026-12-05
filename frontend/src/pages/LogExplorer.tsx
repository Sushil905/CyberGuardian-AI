import React, { useEffect, useState } from 'react';
import apiClient from '../services/apiClient';
import { LogEntry } from '../types/api';
import LogDetailDrawer from '../components/logs/LogDetailDrawer';
import UploadModal from '../components/logs/UploadModal';
import BulkIngestForm from '../components/logs/BulkIngestForm';

const LogExplorer: React.FC = () => {
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedLog, setSelectedLog] = useState<LogEntry | null>(null);
  const [isUploadOpen, setIsUploadOpen] = useState(false);
  const [isBulkOpen, setIsBulkOpen] = useState(false);

  // Filters
  const [filters, setFilters] = useState({
    source_ip: '',
    dest_ip: '',
    severity: '',
    event_type: '',
    page: 1
  });

  const fetchLogs = async () => {
    setLoading(true);
    try {
      const params = {
        source_ip: filters.source_ip || undefined,
        destination_ip: filters.dest_ip || undefined,
        severity: filters.severity || undefined,
        event_type: filters.event_type || undefined,
        page: filters.page,
      };
      const response = await apiClient.get('/logs/events', { params });
      setLogs(response.data.data.items);
    } catch (err) {
      console.error('Error fetching logs', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchLogs();
  }, [filters]);

  return (
    <div className="space-y-6 h-full flex flex-col">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold text-white tracking-tight">Log Explorer</h1>
          <p className="text-slate-400">Investigate and analyze security events</p>
        </div>
        <div className="flex gap-3">
          <button
            onClick={() => setIsBulkOpen(!isBulkOpen)}
            className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-white text-sm font-medium rounded-lg transition-all border border-slate-700"
          >
            Bulk Ingest
          </button>
          <button
            onClick={() => setIsUploadOpen(true)}
            className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white text-sm font-bold rounded-lg transition-all shadow-lg shadow-sky-900/20"
          >
            Upload Logs
          </button>
        </div>
      </div>

      {isBulkOpen && (
        <BulkIngestForm onSuccess={() => { setIsBulkOpen(false); fetchLogs(); }} />
      )}

      {/* Filter Bar */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4 p-4 bg-slate-900/50 border border-slate-800 rounded-2xl backdrop-blur-sm">
        <div className="space-y-1">
          <label className="text-[10px] uppercase font-bold text-slate-500">Source IP</label>
          <input
            className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-sm text-slate-200 focus:ring-1 focus:ring-sky-500 outline-none"
            value={filters.source_ip}
            onChange={(e) => setFilters({...filters, source_ip: e.target.value})}
            placeholder="192.168..."
          />
        </div>
        <div className="space-y-1">
          <label className="text-[10px] uppercase font-bold text-slate-500">Dest IP</label>
          <input
            className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-sm text-slate-200 focus:ring-1 focus:ring-sky-500 outline-none"
            value={filters.dest_ip}
            onChange={(e) => setFilters({...filters, dest_ip: e.target.value})}
            placeholder="10.0.0..."
          />
        </div>
        <div className="space-y-1">
          <label className="text-[10px] uppercase font-bold text-slate-500">Severity</label>
          <select
            className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-sm text-slate-200 focus:ring-1 focus:ring-sky-500 outline-none appearance-none"
            value={filters.severity}
            onChange={(e) => setFilters({...filters, severity: e.target.value})}
          >
            <option value="">All Severities</option>
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
        </div>
        <div className="space-y-1">
          <label className="text-[10px] uppercase font-bold text-slate-500">Event Type</label>
          <input
            className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-sm text-slate-200 focus:ring-1 focus:ring-sky-500 outline-none"
            value={filters.event_type}
            onChange={(e) => setFilters({...filters, event_type: e.target.value})}
            placeholder="e.g. ssh_login"
          />
        </div>
      </div>

      {/* Logs Table */}
      <div className="flex-1 overflow-hidden bg-slate-900/40 border border-slate-800 rounded-2xl shadow-xl flex flex-col">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse table-fixed">
            <thead className="bg-slate-900 sticky top-0 z-10">
              <tr className="text-slate-400 text-[11px] uppercase tracking-wider border-b border-slate-800">
                <th className="px-4 py-3 w-48 font-medium">Timestamp</th>
                <th className="px-4 py-3 w-40 font-medium">Event Type</th>
                <th className="px-4 py-3 w-32 font-medium">Severity</th>
                <th className="px-4 py-3 w-40 font-medium">Source IP</th>
                <th className="px-4 py-3 w-40 font-medium">Dest IP</th>
                <th className="px-4 py-3 font-medium">Username</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {loading ? (
                <tr>
                  <td colSpan={6} className="py-20 text-center">
                    <div className="flex flex-col items-center gap-3">
                      <div className="animate-spin rounded-full h-8 w-8 border-t-2 border-sky-500"></div>
                      <p className="text-slate-500 text-sm">Fetching event logs...</p>
                    </div>
                  </td>
                </tr>
              ) : logs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-20 text-center text-slate-500 italic">
                    No logs found matching the current filters.
                  </td>
                </tr>
              ) : (
                logs.map((log) => (
                  <tr
                    key={log.id}
                    onClick={() => setSelectedLog(log)}
                    className="hover:bg-sky-500/5 cursor-pointer transition-colors group"
                  >
                    <td className="px-4 py-2 text-xs font-mono text-slate-400">{new Date(log.event_time).toLocaleString()}</td>
                    <td className="px-4 py-2 text-xs font-medium text-slate-200">{log.event_type}</td>
                    <td className="px-4 py-2">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                        log.severity === 'critical' ? 'bg-red-500/10 text-red-400 border border-red-500/20' :
                        log.severity === 'high' ? 'bg-orange-500/10 text-orange-400 border border-orange-500/20' :
                        log.severity === 'medium' ? 'bg-yellow-500/10 text-yellow-400 border border-yellow-500/20' :
                        'bg-green-500/10 text-green-400 border border-green-500/20'
                      }`}>
                        {log.severity}
                      </span>
                    </td>
                    <td className="px-4 py-2 text-xs font-mono text-slate-300">{log.source_ip || '—'}</td>
                    <td className="px-4 py-2 text-xs font-mono text-slate-300">{log.destination_ip || '—'}</td>
                    <td className="px-4 py-2 text-xs text-slate-400">{log.username || '—'}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div className="p-4 bg-slate-900 border-t border-slate-800 flex items-center justify-between">
          <p className="text-xs text-slate-500">Showing page {filters.page} of logs</p>
          <div className="flex gap-2">
            <button
              disabled={filters.page === 1}
              onClick={() => setFilters({...filters, page: filters.page - 1})}
              className="px-3 py-1 bg-slate-800 hover:bg-slate-700 disabled:opacity-30 text-white text-xs rounded transition-all"
            >
              Previous
            </button>
            <button
              onClick={() => setFilters({...filters, page: filters.page + 1})}
              className="px-3 py-1 bg-slate-800 hover:bg-slate-700 text-white text-xs rounded transition-all"
            >
              Next
            </button>
          </div>
        </div>
      </div>

      <LogDetailDrawer
        log={selectedLog}
        onClose={() => setSelectedLog(null)}
      />

      <UploadModal
        isOpen={isUploadOpen}
        onClose={() => setIsUploadOpen(false)}
        onSuccess={() => { setIsUploadOpen(false); fetchLogs(); }}
      />
    </div>
  );
};

export default LogExplorer;
