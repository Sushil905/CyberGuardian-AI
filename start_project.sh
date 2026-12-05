#!/bin/bash

# CyberGuardian AI - Master Launch Script
# This script automates the startup of DB, Backend, and Frontend

echo "🛡️  Initializing CyberGuardian AI Systems..."

# 1. Database Startup
echo "📦 Starting Database and Redis..."
docker-compose up -d

# 2. Backend Setup & Startup
echo "⚙️  Configuring Backend..."
python3 -m venv venv_pro
source venv_pro/bin/activate
pip install --upgrade pip
pip install fastapi uvicorn sqlalchemy psycopg2-binary pydantic-settings "python-jose[cryptography]" "passlib[bcrypt]" alembic

echo "🚀 Launching Backend API on port 8000..."
# Run backend in background
nohup uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 > backend.log 2>&1 &

# 3. Frontend Setup & Startup
echo "🎨 Configuring Frontend..."
cd frontend
npm install
echo "🚀 Launching Frontend UI on port 5173..."
# Run frontend in background
nohup npm run dev -- --port 5173 > frontend.log 2>&1 &
cd ..

echo "---------------------------------------------------"
echo "✅ SYSTEM ONLINE"
echo "🌐 Access your SOC Dashboard at: http://localhost:5173"
echo "🌐 Access API Docs at: http://localhost:8000/docs"
echo "---------------------------------------------------"
echo "Note: Keep this terminal open or check logs in backend.log and frontend.log"
