#!/usr/bin/env bash
# ARCANE update script: ① Docker update (new image and restart)  ② local build update (rebuild the binary)
# Counterpart of install.sh: install handles the first deployment, update handles upgrading to a new version.
# DB migrations need no manual step — arcane idempotently reruns schema.sql on every start (including ADD COLUMN/CREATE
# INDEX IF NOT EXISTS), so "restart = migrate". Data (the pgdata volume, ./data, ./skills) is unaffected.
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }

# ── Optional: sync the repository to the latest code (compose/scripts/locally built sources are all updated through it) ───────
sync_repo(){
  [ -d .git ] && command -v git >/dev/null 2>&1 || { warn "Not a git working copy, skipping git pull"; return; }
  [ "$(ask 'Pull the latest code (git pull --ff-only)? (y/n)' y)" = y ] || return
  if ! git pull --ff-only; then
    warn "git pull could not fast-forward (local changes or a diverged branch) — handle it manually and retry; this run keeps the current code"
  fi
}

# ── ① Docker update ───────────────────────────────
update_docker(){
  command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 \
    || die "docker / docker compose not detected; please deploy with ./install.sh first"
  [ -f .env ] || die ".env not found; please run ./install.sh to complete the first deployment"

  # Optional: upgrade to a specific version tag (if left empty, keep ARCANE_TAG from .env, defaulting to latest)
  local tag; tag="$(ask 'Target image tag (Enter to keep .env / latest)' '')"
  if [ -n "$tag" ]; then
    if grep -q '^ARCANE_TAG=' .env; then
      sed -i.bak "s|^ARCANE_TAG=.*|ARCANE_TAG=${tag}|" .env && rm -f .env.bak
    else
      printf '\nARCANE_TAG=%s\n' "$tag" >> .env
    fi
    ok "ARCANE_TAG set to ${tag}"
  fi

  # Touch only arcane: postgres is a fixed 16-alpine and does not need to be upgraded along (pulling it is a pure waste of bandwidth,
  # and a major version change also carries compatibility risk). arcane declares depends_on postgres, so when up is given the service name
  # and pg is not running it is brought up automatically, while one already running is kept as-is and not rebuilt.
  if grep -q '^ARCANE_IMAGE=.' .env; then
    info "Pulling the new image (arcane only)…"
    docker compose pull arcane
  else
    info "Building the new image (arcane only)…"
    docker compose build arcane
  fi
  info "Rebuilding and starting (arcane migrates the schema automatically on restart)…"
  docker compose up -d arcane
  ok "Update complete → http://localhost:2705"
  info "View logs: docker compose logs -f arcane"
  info "Clean up old images (optional): docker image prune -f"
}

# ── ② Local build update ──────────────────────────────
update_local(){
  command -v go >/dev/null 2>&1 || die "Go (>=1.26) not detected: https://go.dev/dl/"
  [ -f config.json ] || warn "config.json not found — if this is a first deployment, use ./install.sh instead"
  ok "Go: $(go version)"

  if command -v npm >/dev/null 2>&1; then
    info "Rebuilding the frontend static output…"
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && cp -r web/out server/webui/dist
    info "Recompiling the embedded single binary…"
    CGO_ENABLED=0 go build -tags embedui -trimpath -o arcane ./cmd/arcane
  else
    warn "npm not detected: building the backend **without the embedded frontend** (the frontend must be run separately with npm run dev)"
    CGO_ENABLED=0 go build -o arcane ./cmd/arcane
  fi
  ok "Build complete → ./arcane"
  warn "Restart the running arcane process for it to take effect (the schema is migrated automatically on restart)"
}

echo "=============================="
echo "  ARCANE update"
echo "  1) Docker update (new image and restart)"
echo "  2) Local update (recompile with go)"
echo "=============================="
case "$(ask 'Choose' 1)" in
  1) sync_repo; update_docker ;;
  2) sync_repo; update_local ;;
  *) die "Invalid choice" ;;
esac
