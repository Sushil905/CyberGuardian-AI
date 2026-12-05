import React, { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import apiClient from '../services/apiClient';
import AIInsightPanel from '../components/incidents/AIInsightPanel';

const IncidentDetail: React.FC = () => {
  const { id } = useParams();
  const navigate = useNavigate();
  const [incident, setIncident] = useState<any>(null);
  const [responseLog, setResponseLog] = useState('');
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    const fetchIncident = async () => {
      try {
        const res = await apiClient.get(`/incidents/${id}`);
        setIncident(res.data.data);
        setResponseLog(res.data.data.resolution_log || '');
      } catch (err) {
        console.error('Error fetching incident', err);
      } finally {
        setIsLoading(false);
      }
    };
    fetchIncident();
  }, [id]);

  const updateStatus = async (newStatus: string) => {
    try {
      await apiClient.patch(`/incidents/${id}`, { status: newStatus });
      setIncident({ ...incident, status: newStatus });
    } catch (err) {
      alert('Failed to update status');
    }
  };

  const saveResolution = async () => {
    try {
      await apiClient.patch(`/incidents/${id}`, { resolution_log: responseLog });
      alert('Response log saved successfully');
    } catch (err) {
      alert('Failed to save log');
    }
  };

  if (isLoading) return <div className="h-full flex items-center justify-center text-white">Loading Incident...</div>;
  if (!incident) return <div className="h-full flex items-center justify-center text-white">Incident not found.</div>;

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-8 h-full">
      {/* Left Column: Incident Management */}
      <div className="lg:col-span-2 space-y-6">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-3xl font-bold text-white tracking-tight">Incident #{id?.slice(0,8)}</h1>
            <p className="text-slate-400">Response & Mitigation Workspace</p>
          </div>
          <div className="flex items-center gap-3">
            <span className="text-xs font-bold text-slate-500 uppercase">Current Status:</span>
            <select
              value={incident.status}
              onChange={(e) => updateStatus(e.target.value)}
              className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-1.5 text-sm text-white focus:ring-2 focus:ring-sky-500 outline-none"
            >
              <option value="open">Open</option>
              <option value="investigating">Investigating</option>
              <option value="resolved">Resolved</option>
            </select>
          </div>
        </div>

        <div className="bg-slate-900/40 border border-slate-800 rounded-2xl p-6 space-y-6 shadow-xl">
          <div className="grid grid-cols-2 gap-4">
            <div className="space-y-1">
              <p className="text-xs font-bold text-slate-500 uppercase">Linked Alert</p>
              <p className="text-lg font-medium text-sky-400">{incident.alert_title || 'Unknown Threat'}</p>
            </div>
            <div className="space-y-1">
              <p className="text-xs font-bold text-slate-500 uppercase">Created At</p>
              <p className="text-sm text-slate-300">{new Date(incident.created_at).toLocaleString()}</p>
            </div>
          </div>

          <div className="space-y-3">
            <div className="flex justify-between items-center">
              <h3 className="text-sm font-bold text-slate-400 uppercase tracking-wider">Analyst Response Log</h3>
              <button
                onClick={saveResolution}
                className="px-3 py-1 bg-sky-600 hover:bg-sky-500 text-white text-xs font-bold rounded transition-all"
              >
                Save Log
              </button>
            </div>
            <textarea
              className="w-full h-64 bg-slate-950 border border-slate-800 rounded-xl p-4 font-mono text-sm text-slate-300 focus:ring-2 focus:ring-sky-500 outline-none transition-all"
              placeholder="Document mitigation steps, evidence found, and resolution path..."
              value={responseLog}
              onChange={(e) => setResponseLog(e.target.value)}
            />
          </div>
        </div>
      </div>

      {/* Right Column: AI Intelligence */}
      <div className="lg:col-span-1">
        <AIInsightPanel
          riskScore={incident.risk_score || 0}
          recommendations={incident.ai_recommendations || []}
          aiAnalysis={incident.ai_analysis || ''}
        />
      </div>
    </div>
  );
};

export default IncidentDetail;
