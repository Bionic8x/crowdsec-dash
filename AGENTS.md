# crowdsec-dash

A dashboard plus CrowdSec agent plus optional NPM bouncer, for a CrowdSec LAPI running on OPNsense. README.md, SETUP.md and HOW-IT-WORKS.md describe the design; read the relevant one before changing behaviour.

## Rules
- This repo is PUBLIC. Never commit real domains, LAN IPs, hostnames, tokens or log excerpts.
  - Use `example.com` and documentation or demo address ranges.
  - Screenshots must come from the demo stack (`sh test/demo.sh`), never from a real deployment.
- Test changes on the local stack in `test/` (see test/README.md) against its throwaway LAPI before calling them done. In Git Bash, run `export MSYS_NO_PATHCONV=1` first.
- Keep `.env.example`, `docker-compose.yml` and SETUP.md in step. A new setting needs all three.
- `crowdsecurity/crowdsec:latest` is intentional. If a release breaks the agent, pin the last good version and note it in the compose comment.
- The bouncer's security model depends on its compose settings: `cap_drop: [ALL]`, `cap_add: [KILL, DAC_OVERRIDE]`, `read_only` and `no-new-privileges`. Don't widen them without explaining why.
- Every service in `test/docker-compose.test.yml` or `test/docker-compose.demo.yml` that joins the default network needs a fixed `ipv4_address`. Otherwise one started before `lapi` can take `172.31.99.2`, and `lapi` fails with "Address already in use".
- Keep container state in bind-mounted folders under ./state/ (or ./data/), never named volumes: folder-based backups such as Unraid's Appdata Backup can't copy named volumes.
- The dashboard makes no runtime CDN calls. Bundle third-party files in `dashboard/static/vendor/` with their licence and a README credit (d3, fonts), or fetch them at build time against a pinned SHA-256 (the world map, in the Dockerfile).
- Personal deployment details (addresses, paths, how the real server is updated) go in `CLAUDE.local.md` (or `AGENTS.override.md` for Codex), which are never committed.
- A list query that sorts and LIMITs, with a subquery per row, needs an index on its sort column. Without one, SQLite runs the subqueries for every row before sorting, and LIMIT saves nothing. Check `EXPLAIN QUERY PLAN` (no `USE TEMP B-TREE FOR ORDER BY`) on a real-sized database: the test stack's few rows won't show it.
