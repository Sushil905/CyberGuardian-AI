export type UserRole = 'admin' | 'security_analyst';

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
}

export interface AuthToken {
  access_token: string;
  refresh_token: string;
  user: User;
}

export interface LoginRequest {
  email: string;
  password: string;
}

export interface LogEntry {
  id: string;
  event_time: string;
  event_type: string;
  source_ip: string | null;
  destination_ip: string | null;
  destination_port: number | null;
  severity: 'low' | 'medium' | 'high' | 'critical';
  username: string | null;
  hostname: string | null;
  location: string | null;
  raw_event: any;
}

export interface Alert {
  id: string;
  title: string;
  description: string | null;
  severity: 'low' | 'medium' | 'high' | 'critical';
  status: 'new' | 'open' | 'investigating' | 'resolved' | 'false_positive';
  source_ip: string | null;
  created_at: string;
  first_seen: string | null;
  last_seen: string | null;
  occurrence_count: number;
}

export interface AlertPage {
  items: Alert[];
  total: number;
  limit: number;
  offset: number;
}

export interface Incident {
  id: string;
  title: string;
  description: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  status: string;
  created_at: string;
  updated_at: string;
}

export interface DashboardSummary {
  total_logs: number;
  total_alerts: number;
  total_threats: number;
  open_alerts: number;
  critical_alerts: number;
  open_incidents: number;
  resolved_incidents: number;
  active_alerts: number;
  severity_distribution: Record<'low' | 'medium' | 'high' | 'critical', number>;
  recent_alerts: DashboardAlert[];
  recent_alert_count: number;
  ai_analysis_stats: {
    total_analyses: number;
    risk_score_count: number;
    average_risk_score: number | null;
    minimum_risk_score: number | null;
    maximum_risk_score: number | null;
  };
}

export interface DashboardAlert {
  id: string;
  title: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  status: string;
  created_at: string;
}

export interface TrendPoint {
  day: string;
  logs: number;
  threats: number;
  alerts: number;
}

export interface ApiSuccess<T> {
  success: boolean;
  message: string;
  data: T;
}

export interface ApiError {
  success: boolean;
  message: string;
  errors: Array<{ code: string | number; message?: string; location?: any }>;
}
