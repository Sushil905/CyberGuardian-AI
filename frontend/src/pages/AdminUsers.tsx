import React, { useEffect, useState } from 'react';
import apiClient from '../services/apiClient';
import { User } from '../types/api';

const AdminUsers: React.FC = () => {
  const [users, setUsers] = useState<User[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [newUser, setNewUser] = useState({ email: '', full_name: '', role: 'security_analyst' });

  useEffect(() => {
    const fetchUsers = async () => {
      setIsLoading(true);
      try {
        const res = await apiClient.get('/users');
        setUsers(res.data.data);
      } catch (err) {
        console.error('Error fetching users', err);
      } finally {
        setIsLoading(false);
      }
    };
    fetchUsers();
  }, []);

  const toggleUserStatus = async (userId: string, currentStatus: boolean) => {
    try {
      await apiClient.patch(`/users/${userId}`, { is_active: !currentStatus });
      setUsers(users.map(u => u.id === userId ? { ...u, is_active: !currentStatus } : u));
    } catch (err) {
      alert('Failed to update user status');
    }
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiClient.post('/users', newUser);
      setNewUser({ email: '', full_name: '', role: 'security_analyst' });
      // Refresh list
      const res = await apiClient.get('/users');
      setUsers(res.data.data);
    } catch (err) {
      alert('Failed to create user');
    }
  };

  if (isLoading) return <div className="h-full flex items-center justify-center text-white">Loading Users...</div>;

  return (
    <div className="space-y-8 h-full">
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-3xl font-bold text-white tracking-tight">Operator Management</h1>
          <p className="text-slate-400">Manage SOC access and analyst permissions</p>
        </div>
      </div>

      {/* Create User Form */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl">
        <h3 className="text-sm font-bold text-slate-400 uppercase tracking-wider mb-4">Onboard New Analyst</h3>
        <form onSubmit={handleCreateUser} className="flex flex-wrap gap-4 items-end">
          <div className="space-y-1">
            <label className="text-[10px] font-bold text-slate-500 uppercase">Full Name</label>
            <input
              className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-sm text-white outline-none"
              value={newUser.full_name}
              onChange={(e) => setNewUser({...newUser, full_name: e.target.value})}
              required
            />
          </div>
          <div className="space-y-1">
            <label className="text-[10px] font-bold text-slate-500 uppercase">Email</label>
            <input
              className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-sm text-white outline-none"
              value={newUser.email}
              onChange={(e) => setNewUser({...newUser, email: e.target.value})}
              required
            />
          </div>
          <div className="space-y-1">
            <label className="text-[10px] font-bold text-slate-500 uppercase">Role</label>
            <select
              className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-sm text-white outline-none"
              value={newUser.role}
              onChange={(e) => setNewUser({...newUser, role: e.target.value})}
            >
              <option value="security_analyst">Security Analyst</option>
              <option value="admin">Administrator</option>
            </select>
          </div>
          <button className="px-6 py-2 bg-sky-600 hover:bg-sky-500 text-white text-sm font-bold rounded-lg transition-all">
            Create Account
          </button>
        </form>
      </div>

      {/* Users Table */}
      <div className="bg-slate-900/40 border border-slate-800 rounded-2xl overflow-hidden shadow-xl">
        <table className="w-full text-left border-collapse">
          <thead className="bg-slate-900 text-slate-400 text-xs uppercase tracking-wider">
            <tr className="border-b border-slate-800">
              <th className="px-6 py-4 font-medium">Operator</th>
              <th className="px-6 py-4 font-medium">Role</th>
              <th className="px-6 py-4 font-medium">Status</th>
              <th className="px-6 py-4 font-medium text-right">Access</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {users.map((user) => (
              <tr key={user.id} className="hover:bg-slate-800/30 transition-colors">
                <td className="px-6 py-4">
                  <div className="flex items-center gap-3">
                    <div className="w-8 h-8 rounded-full bg-slate-800 flex items-center justify-center text-xs font-bold text-slate-400">
                      {user.full_name.charAt(0)}
                    </div>
                    <div>
                      <p className="text-sm font-medium text-white">{user.full_name}</p>
                      <p className="text-[10px] text-slate-500 font-mono">{user.email}</p>
                    </div>
                  </div>
                </td>
                <td className="px-6 py-4">
                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase border ${
                    user.role === 'admin' ? 'bg-purple-500/10 text-purple-400 border-purple-500/20' : 'bg-slate-500/10 text-slate-400 border-slate-500/20'
                  }`}>
                    {user.role}
                  </span>
                </td>
                <td className="px-6 py-4">
                  <span className={`text-xs ${user.is_active ? 'text-green-400' : 'text-red-400'}`}>
                    {user.is_active ? '● Active' : '○ Deactivated'}
                  </span>
                </td>
                <td className="px-6 py-4 text-right">
                  <button
                    onClick={() => toggleUserStatus(user.id, user.is_active)}
                    className={`px-3 py-1 rounded-lg text-xs font-bold transition-all ${
                      user.is_active
                        ? 'bg-red-500/10 text-red-400 hover:bg-red-500 hover:text-white'
                        : 'bg-green-500/10 text-green-400 hover:bg-green-500 hover:text-white'
                    }`}
                  >
                    {user.is_active ? 'Revoke' : 'Restore'}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};

export default AdminUsers;
