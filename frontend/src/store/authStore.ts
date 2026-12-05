import { create } from 'zustand';
import { User, AuthToken } from '../types/api';

interface AuthState {
  user: User | null;
  isAuthenticated: boolean;
  setAuth: (tokenData: AuthToken) => void;
  logout: () => void;
  hydrateAuth: () => void;
}

export const useAuthStore = create<AuthState>((set) => ({
  user: null,
  isAuthenticated: false,

  setAuth: (tokenData) => {
    localStorage.setItem('access_token', tokenData.access_token);
    localStorage.setItem('refresh_token', tokenData.refresh_token);
    localStorage.setItem('user', JSON.stringify(tokenData.user));

    set({
      user: tokenData.user,
      isAuthenticated: true,
    });
  },

  logout: () => {
    localStorage.removeItem('access_token');
    localStorage.removeItem('refresh_token');
    localStorage.removeItem('user');

    set({
      user: null,
      isAuthenticated: false,
    });
  },

  hydrateAuth: () => {
    const token = localStorage.getItem('access_token');
    const userJson = localStorage.getItem('user');

    if (!token || !userJson) {
      localStorage.removeItem('access_token');
      localStorage.removeItem('refresh_token');
      localStorage.removeItem('user');
      return;
    }

    try {
      const user = JSON.parse(userJson) as User;
      if (!user.id || !user.email || !user.role) {
        throw new Error('Stored user profile is incomplete');
      }
      set({
        user,
        isAuthenticated: true,
      });
    } catch (error) {
      console.error('Failed to hydrate auth state', error);
      localStorage.removeItem('access_token');
      localStorage.removeItem('refresh_token');
      localStorage.removeItem('user');
    }
  },
}));

if (typeof window !== 'undefined') {
  useAuthStore.getState().hydrateAuth();
}
