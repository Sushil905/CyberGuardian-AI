import React from 'react';

interface AIInsightPanelProps {
  riskScore: number;
  recommendations: string[];
  aiAnalysis: string;
}

const AIInsightPanel: React.FC<AIInsightPanelProps> = ({ riskScore, recommendations, aiAnalysis }) => {
  return (
    <div className="space-y-6 bg-slate-900/50 border border-slate-800 rounded-2xl p-6 backdrop-blur-sm shadow-xl">
      <div className="flex items-center gap-2 mb-2">
        <div className="p-1.5 bg-purple-500/20 rounded-lg border border-purple-500/30">
          <svg className="w-5 h-5 text-purple-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M13 10V3L4 14h7v7l9-11h-7z" />
          </svg>
        </div>
        <h3 className="text-lg font-bold text-white">AI Threat Intelligence</h3>
      </div>

      {/* Risk Score Gauge */}
      <div className="space-y-3">
        <div className="flex justify-between items-end">
          <span className="text-xs font-medium text-slate-400 uppercase tracking-wider">AI Calculated Risk Score</span>
          <span className={`text-2xl font-black font-mono ${riskScore > 75 ? 'text-red-500' : riskScore > 40 ? 'text-yellow-500' : 'text-green-500'}`}>
            {riskScore}/100
          </span>
        </div>
        <div className="h-3 w-full bg-slate-800 rounded-full overflow-hidden border border-slate-700">
          <div
            className={`h-full transition-all duration-1000 ${riskScore > 75 ? 'bg-red-500 shadow-[0_0_10px_rgba(239,68,68,0.5)]' : riskScore > 40 ? 'bg-yellow-500' : 'bg-green-500'}`}
            style={{ width: `${riskScore}%` }}
          />
        </div>
      </div>

      {/* AI Analysis Text */}
      <div className="p-4 bg-slate-950 rounded-xl border border-slate-800">
        <p className="text-sm text-slate-300 leading-relaxed italic">
          "{aiAnalysis || 'AI is currently analyzing the threat pattern...'}"
        </p>
      </div>

      {/* Actionable Recommendations */}
      <div className="space-y-3">
        <span className="text-xs font-medium text-slate-400 uppercase tracking-wider">Recommended Mitigations</span>
        <div className="space-y-2">
          {recommendations.map((rec, idx) => (
            <div key={idx} className="flex items-start gap-3 p-3 bg-slate-800/30 hover:bg-slate-800/50 rounded-lg border border-slate-700/50 transition-all cursor-pointer group">
              <input type="checkbox" className="mt-1 rounded border-slate-700 bg-slate-900 text-sky-500 focus:ring-sky-500" />
              <span className="text-sm text-slate-300 group-hover:text-white transition-colors">{rec}</span>
            </div>
          ))}
          {recommendations.length === 0 && (
            <p className="text-xs text-slate-500 italic">No specific recommendations at this time.</p>
          )}
        </div>
      </div>
    </div>
  );
};

export default AIInsightPanel;
