import React from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { TrendPoint } from '../../types/api';

interface TrendChartProps {
  data: TrendPoint[];
  isLoading: boolean;
}

const formatDay = (day: string) => new Date(`${day}T00:00:00`).toLocaleDateString(undefined, {
  month: 'short',
  day: 'numeric',
});

const TrendChart: React.FC<TrendChartProps> = ({ data, isLoading }) => (
  <section className="panel">
    <div className="panel-heading">
      <div>
        <h2 className="panel-title">Activity trends</h2>
        <p className="panel-subtitle">Daily logs, detections, and alerts</p>
      </div>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, color: 'var(--text-secondary)', fontSize: 10 }}>
        <LegendItem color="var(--cyan)" label="Logs" />
        <LegendItem color="var(--violet)" label="Threats" />
        <LegendItem color="var(--danger)" label="Alerts" />
      </div>
    </div>
    <div className="trend-chart">
      {isLoading ? (
        <div className="empty-state">Loading activity…</div>
      ) : data.length === 0 ? (
        <div className="empty-state">No activity data for this period.</div>
      ) : (
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -18 }}>
            <defs>
              <linearGradient id="logsFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--cyan)" stopOpacity={0.28} />
                <stop offset="95%" stopColor="var(--cyan)" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="threatsFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--violet)" stopOpacity={0.24} />
                <stop offset="95%" stopColor="var(--violet)" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="alertsFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--danger)" stopOpacity={0.22} />
                <stop offset="95%" stopColor="var(--danger)" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid stroke="var(--border)" strokeDasharray="3 5" vertical={false} />
            <XAxis
              dataKey="day"
              tickFormatter={formatDay}
              tick={{ fill: 'var(--text-muted)', fontSize: 10 }}
              tickLine={false}
              axisLine={false}
              dy={8}
            />
            <YAxis
              tick={{ fill: 'var(--text-muted)', fontSize: 10 }}
              tickLine={false}
              axisLine={false}
              allowDecimals={false}
            />
            <Tooltip
              labelFormatter={(label) => formatDay(String(label))}
              contentStyle={{
                background: 'var(--surface-raised)',
                border: '1px solid var(--border)',
                borderRadius: 10,
                color: 'var(--text-primary)',
                fontSize: 11,
              }}
              itemStyle={{ color: 'var(--text-secondary)' }}
            />
            <Area type="monotone" dataKey="logs" name="Logs" stroke="var(--cyan)" fill="url(#logsFill)" strokeWidth={2.5} />
            <Area type="monotone" dataKey="threats" name="Threats" stroke="var(--violet)" fill="url(#threatsFill)" strokeWidth={2.5} />
            <Area type="monotone" dataKey="alerts" name="Alerts" stroke="var(--danger)" fill="url(#alertsFill)" strokeWidth={2.5} />
          </AreaChart>
        </ResponsiveContainer>
      )}
    </div>
  </section>
);

const LegendItem: React.FC<{ color: string; label: string }> = ({ color, label }) => (
  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
    <span style={{ width: 7, height: 7, borderRadius: '50%', background: color }} />
    {label}
  </span>
);

export default TrendChart;
