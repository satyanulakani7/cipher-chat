#!/usr/bin/env bash

# CIPHER CHAT — Quick Start Script

set -e

echo ""
echo "╔══════════════════════════════════════╗"
echo "║   🔐 CIPHER CHAT — Quick Start       ║"
echo "╚══════════════════════════════════════╝"
echo ""

# Check Node.js
if ! command -v node &>/dev/null; then
  echo "❌ Node.js is required. Download from https://nodejs.org"
  exit 1
fi

NODE_VER=$(node -e "console.log(process.versions.node.split('.')[0])")
if [ "$NODE_VER" -lt 18 ]; then
  echo "❌ Node.js 18+ required (you have $(node --version))"
  exit 1
fi

echo "✓ Node.js $(node --version) detected"

# Install server deps
echo ""
echo "📦 Installing server dependencies..."
cd server
npm install --silent
if [ ! -f .env ]; then
  cp .env.example .env
  echo "⚠️  Created server/.env from example."
  echo "   IMPORTANT: Set a strong JWT_SECRET in server/.env before production use!"
fi
cd ..

# Install client deps
echo ""
echo "📦 Installing client dependencies..."
cd client
npm install --silent
cd ..

echo ""
echo "✅ Setup complete!"
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Start the server  →  cd server && npm run dev"
echo "  Start the client  →  cd client && npm run dev"
echo ""
echo "  Then open http://localhost:5173 in TWO browser"
echo "  windows and register a different account in each."
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
