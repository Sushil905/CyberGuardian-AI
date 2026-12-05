import React, { useState } from 'react';
import apiClient from '../../services/apiClient';

interface UploadModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: () => void;
}

const UploadModal: React.FC<UploadModalProps> = ({ isOpen, onClose, onSuccess }) => {
  const [file, setFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [result, setResult] = useState<{ records: number, alerts: number } | null>(null);

  if (!isOpen) return null;

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      const selectedFile = e.target.files[0];
      if (selectedFile.name.endsWith('.csv') || selectedFile.name.endsWith('.json')) {
        setFile(selectedFile);
        setResult(null);
      } else {
        alert('Only .csv and .json files are supported');
      }
    }
  };

  const handleUpload = async () => {
    if (!file) return;
    setUploading(true);

    const formData = new FormData();
    formData.append('file', file);

    try {
      const response = await apiClient.post('/logs/upload', formData, {
        headers: { 'Content-Type': 'multipart/form-data' }
      });

      if (response.data.success) {
        setResult({
          records: response.data.data.count || 0,
          alerts: response.data.data.alerts_triggered || 0
        });
      }
    } catch (err) {
      alert('Upload failed. Please check file format.');
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div className="absolute inset-0 bg-slate-950/70 backdrop-blur-sm" onClick={onClose} />

      <div className="relative w-full max-w-lg bg-slate-900 border border-slate-800 rounded-2xl shadow-2xl p-8 animate-in zoom-in-95 duration-200">
        <div className="flex justify-between items-center mb-6">
          <h3 className="text-xl font-bold text-white">Ingest Security Logs</h3>
          <button onClick={onClose} className="text-slate-400 hover:text-white">✕</button>
        </div>

        {!result ? (
          <div className="space-y-6">
            <div
              className={`border-2 border-dashed rounded-2xl p-10 text-center transition-all cursor-pointer
                ${file ? 'border-sky-500 bg-sky-500/5' : 'border-slate-800 hover:border-slate-700 bg-slate-950/50'}`}
              onClick={() => document.getElementById('fileInput')?.click()}
            >
              <input
                id="fileInput"
                type="file"
                className="hidden"
                accept=".csv,.json"
                onChange={handleFileChange}
              />
              <div className="flex flex-col items-center gap-3">
                <div className="p-3 bg-slate-800 rounded-full text-slate-400">
                  <svg className="w-8 h-8" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M7 16a4 4 0 01-.88-7.903A5 5 0 1115.9 6L16 6a5 5 0 011 9.9M15 13l-3-3m0 0l-3 3m3-3v12" />
                  </svg>
                </div>
                <p className="text-sm font-medium text-slate-300">
                  {file ? file.name : 'Drag & Drop logs or click to browse'}
                </p>
                <p className="text-xs text-slate-500">Supported formats: .csv, .json</p>
              </div>
            </div>

            <button
              onClick={handleUpload}
              disabled={!file || uploading}
              className="w-full py-3 bg-sky-600 hover:bg-sky-500 disabled:bg-slate-800 text-white font-bold rounded-xl transition-all shadow-lg shadow-sky-900/20"
            >
              {uploading ? 'Processing Ingestion...' : 'Start Bulk Upload'}
            </button>
          </div>
        ) : (
          <div className="text-center space-y-6 py-4">
            <div className="w-16 h-16 bg-green-500/20 text-green-500 rounded-full flex items-center justify-center mx-auto border border-green-500/30">
              <svg className="w-8 h-8" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M5 13l4 4L19 7" />
              </svg>
            </div>
            <div>
              <h4 className="text-lg font-bold text-white">Ingestion Complete</h4>
              <p className="text-slate-400 text-sm mt-2">
                Successfully uploaded <span className="text-sky-400 font-bold">{result.records}</span> records. <br />
                Triggered <span className="text-red-400 font-bold">{result.alerts}</span> new security alerts.
              </p>
            </div>
            <button
              onClick={() => { setResult(null); setFile(null); onClose(); onSuccess(); }}
              className="w-full py-3 bg-slate-800 hover:bg-slate-700 text-white font-bold rounded-xl transition-all"
            >
              Close & Refresh
            </button>
          </div>
        )}
      </div>
    </div>
  );
};

export default UploadModal;
