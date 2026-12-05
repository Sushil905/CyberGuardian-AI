import React, { useState } from 'react';
import axios from 'axios';
import { useNavigate } from 'react-router-dom';
import { Loader2, LockKeyhole, ShieldCheck } from 'lucide-react';
import apiClient from '../services/apiClient';
import { useAuthStore } from '../store/authStore';
import { ApiSuccess, AuthToken, LoginRequest } from '../types/api';

const LoginPage: React.FC = () => {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const navigate = useNavigate();
  const setAuth = useAuthStore((state) => state.setAuth);

  const handleLogin = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);
    setIsLoading(true);

    try {
      const loginData: LoginRequest = { email: email.trim(), password };
      const response = await apiClient.post<ApiSuccess<AuthToken>>('/auth/login', loginData);
      setAuth(response.data.data);
      navigate('/dashboard');
    } catch (requestError: unknown) {
      const responseData = axios.isAxiosError(requestError) ? requestError.response?.data : null;
      const message = responseData?.message ?? responseData?.detail;
      setError(
        typeof message === 'string'
          ? message
          : 'Sign-in failed. Check your email and password, then try again.',
      );
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <main className="login-shell">
      <section className="login-card" aria-labelledby="login-title">
        <div className="login-brand">
          <span className="login-brand-mark"><ShieldCheck size={25} strokeWidth={2.2} /></span>
          <div>
            <h1>CyberGuardian <span style={{ color: 'var(--accent)' }}>AI</span></h1>
            <p>Security operations center</p>
          </div>
        </div>

        <div className="login-intro">
          <h2 id="login-title">Welcome back</h2>
          <p>Sign in to continue to your security workspace.</p>
        </div>

        <form onSubmit={handleLogin} className="login-form">
          <div className="login-field">
            <label htmlFor="email">Corporate email</label>
            <input
              id="email"
              type="email"
              autoComplete="username"
              required
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              placeholder="analyst@company.com"
            />
          </div>
          <div className="login-field">
            <label htmlFor="password">Password</label>
            <input
              id="password"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              placeholder="Enter your password"
            />
          </div>

          {error && <div className="login-error" role="alert">{error}</div>}

          <button type="submit" className="login-submit" disabled={isLoading}>
            {isLoading ? <Loader2 size={16} className="animate-spin" /> : <LockKeyhole size={15} />}
            {isLoading ? 'Verifying access…' : 'Sign in securely'}
          </button>
        </form>

        <p className="login-footnote">
          <LockKeyhole size={12} aria-hidden="true" />
          Protected workspace · Authorized users only
        </p>
      </section>
    </main>
  );
};

export default LoginPage;
