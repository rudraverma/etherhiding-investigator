# EtherHawk — Deployment Notes

## Deployment target

Deploy via `docker compose` on a host with a **residential public IP** (see README —
datacenter/VPS IPs are suppressed by EtherHiding stage-1 gates). Keep the compose
directory and your `.env` on that host only; never commit `.env`.

## Services & ports

| Service | Container | Host port | Notes |
|---|---|---|---|
| Dashboard UI | `etherhawk-ui` | `${UI_PORT:-8080}` | CyberHawk-branded React SPA |
| Orchestrator API | `etherhawk-api` | `127.0.0.1:${API_PORT:-8094}` | Localhost only — proxied by nginx |
| Interactive browser | `etherhawk-interactive` | `${KASM_PORT:-6901}` | Real Chrome + CDP capture, noVNC desktop |
| Deobfuscator | `etherhawk-deobf` | — (internal) | JS/PS beautify + IOC extract |
| JS sandbox | `etherhawk-sandbox` | — (internal, no egress) | `cap_drop: ALL`, `read_only` |

Pick host ports that don't collide with anything else already running on your box —
see `.env.example` for the overridable `UI_PORT` / `API_PORT` / `KASM_PORT` variables.

## Secrets

All secrets (`ETHERHAWK_DASHBOARD_TOKEN`, `KASM_PASSWORD`, `MISP_URL`, `MISP_API_KEY`)
are read from `.env` on first boot and can be rotated afterwards from the dashboard's
**Settings** tab. Keep your actual values in your own secrets manager / password vault —
**never commit `.env`**, and never record real secret identifiers or vault references
in a file that goes into this repo.

## Manage

```bash
# Start all services
docker compose up -d

# View logs
docker compose logs -f --tail=50

# Restart a single service
docker compose restart etherhawk-api

# Rebuild after a code change
docker compose build etherhawk-api
docker compose up -d --no-deps etherhawk-api

# Stop everything
docker compose down
```

## Access

Dashboard: `http://<your-host>:${UI_PORT:-8080}` — log in with `ETHERHAWK_DASHBOARD_TOKEN`.

Complete MISP configuration from the **Settings** tab in the dashboard (it can be
pre-filled from `.env`, or entered directly there — just verify and save).

> Keep ports 8080 (dashboard) and 6901 (noVNC) off the public internet — put the
> appliance behind a VPN, SSH tunnel, or firewall rule restricted to your own IP.
