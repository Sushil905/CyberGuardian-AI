import React from 'react';
import { LogEntry } from '../../types/api';

interface LogDetailDrawerProps {
  log: LogEntry | null;
  onClose: () => void;
}

const LogDetailDrawer: React.FC<LogDetailDrawerProps> = ({ log, onClose }) => {
  if (!log) return null;

  return (
    <div className="fixed inset-0 z-50 overflow-hidden">
      {/* Backdrop */}
      <div
        className="absolute inset-0 bg-slate-950/60 backdrop-blur-sm transition-opacity"
        onClick={onClose}
      />

      {/* Drawer Content */}
      <div className="absolute inset-y-0 right-0 max-w-2xl w-full bg-slate-900 border-l border-slate-800 shadow-2xl animate-in slide-in-from-right duration-300">
        <div className="h-full flex flex-col">
          {/* Header */}
          <div className="p-6 border-b border-slate-800 flex justify-between items-center bg-slate-900/80 backdrop-blur-md sticky top-0">
            <div>
              <h3 className="text-xl font-bold text-white">Log Event Details</h3>
              <p className="text-xs font-mono text-slate-500">{log.id}</p>
            </div>
            <button
              onClick={onClose}
              className="p-2 hover:bg-slate-800 rounded-lg text-slate-400 hover:text-white transition-colors"
            >
              <svg className="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M6 18L18 6M6 6l12 12" />
              </svg>
            </button>
          </div>

          {/* Body */}
          <div className="flex-1 overflow-y-auto p-6 space-y-8">
            {/* Normalized Fields Grid */}
            <div className="grid grid-cols-2 gap-6">
              <FieldItem label="Event Time" value={log.event_time} />
              <FieldItem label="Event Type" value={log.event_type} />
              <FieldItem label="Source IP" value={log.source_ip} />
              <FieldItem label="Destination IP" value={log.destination_ip} />
              <FieldItem label="Dest Port" value={log.destination_port?.toString()} />
              <FieldItem label="User" value={log.username} />
              <FieldItem label="Hostname" value={log.hostname} />
              <FieldItem label="Location" value={log.location} />
            </div>

            {/* Raw JSON Viewer */}
            <div className="space-y-3">
              <h4 className="text-sm font-semibold text-slate-400 uppercase tracking-wider">Raw Event JSON</h4>
              <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 overflow-x-auto">
                <pre className="text-xs font-mono text-sky-400 leading-relaxed">
                  {JSON.stringify(log.raw_event, null, 2)}
                </pre>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

const FieldItem = ({ label, value }: { label: string, value: any }) => (
  <div className="space-y-1">
    <p className="text-[10px] uppercase font-bold text-slate-500 tracking-wider">{label}</p>
    <p className="text-sm font-mono text-slate-200">{value || '—'}</p>
  </div>
);

export default LogDetailDrawer;
