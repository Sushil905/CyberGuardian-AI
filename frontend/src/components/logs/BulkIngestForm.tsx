import React, { useState } from 'react';
import apiClient from '../../services/apiClient';

interface BulkIngestFormProps {
  onSuccess: () => void;
}

const BulkIngestForm: React.FC<BulkIngestFormProps> = ({ onSuccess }) => {
  const [jsonInput, setJsonInput] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsSubmitting(true);
    try {
      const response = await apiClient.post('/logs/bulk', { events: JSON.parse(jsonInput) });
      if (response.data.success) {
        setJsonInput('');
        onSuccess();
      }
    } catch (err) {
      alert('Invalid JSON format or server error.');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="p-6 bg-slate-900/50 border border-slate-800 rounded-2xl space-y-4">
      <h3 className="text-sm font-bold text-slate-300 uppercase tracking-wider">Manual JSON Ingestion</h3>
      <form onSubmit={handleSubmit} className="space-y-4">
        <textarea
          className="w-full h-32 bg-slate-950 border border-slate-800 rounded-xl p-4 font-mono text-xs text-sky-400 focus:ring-2 focus:ring-sky-500/50 outline-none transition-all"
          placeholder='[{"event_type": "login_attempt", "source_ip": "1.2.3.4", ...}]'
          value={jsonInput}
          onChange={(e) => setJsonInput(e.target.value)}
        />
        <button
          disabled={isSubmitting}
          className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-white text-xs font-bold rounded-lg transition-all disabled:opacity-50"
        >
          {isSubmitting ? 'Ingesting...' : 'Inject Log Batch'}
        </button>
      </form>
    </div>
  );
};

export default BulkIngestForm;
