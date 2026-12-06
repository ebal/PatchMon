# PatchMon

A Docker Compose setup for self-hosting [PatchMon](https://github.com/PatchMon/PatchMon),
a web dashboard for tracking package updates and patch status across your Linux
hosts. It runs the official pre-built images (server, PostgreSQL, [Valkey](https://valkey.io/), and
the [Apache Guacamole](https://guacamole.apache.org/) `guacd` daemon for
in-browser RDP). Every setting comes from a `.env` file, and the database and
Valkey sit on an internal network that nothing outside the stack can reach.

This setup is based on the
[upstream compose file](https://github.com/PatchMon/PatchMon/blob/main/docker/docker-compose.yml),
with these changes:

- Image tags are pinned through variables (no `:latest`).
- The host bind address and host port are separate from the port the server
  listens on inside its container.
- There are two networks: `backend` (internal only, for the database and
  Valkey) and `frontend` (publishes the web UI).
- [Valkey](https://valkey.io/) 9, a Redis-compatible fork, replaces Redis. Its
  compose service is still named `redis`, so PatchMon's `REDIS_*` settings are
  unchanged, and it runs as the unprivileged `valkey` user.
- PostgreSQL 19 (`19-alpine3.24`) instead of upstream's 17. The 19 image keeps
  its data in `/var/lib/postgresql/19/docker`, so the volume (`postgres19_data`)
  is mounted at `/var/lib/postgresql`.
- Only the server gets the full `.env`. The database and Valkey get only the
  variables they need, so secrets like `JWT_SECRET` stay out of them.
- A `backup` service dumps the database every day (see
  [Back up the database](#back-up-the-database)).
- Every service has a healthcheck, and `guacd` runs hardened (read-only root
  filesystem, all capabilities dropped, `no-new-privileges`, memory and CPU
  limits).

## Files

| File | Purpose |
| --- | --- |
| `docker-compose.yml` | Service definitions. Has no secrets. |
| `.env.example` | Template with every variable and a comment on each. Safe to commit. |
| `.env` | Your live config, with secrets. Keep it at `chmod 600` and never commit it. |
| `backup/backup.sh` | Daily database backup script, run by the `backup` service. |
| `scap/` | OpenSCAP content for Arch Linux and Ubuntu 26.04 hosts, mounted into the server. See [scap/README.md](scap/README.md). |

### OpenSCAP on Arch Linux

Upstream PatchMon has no OpenSCAP content for Arch, so compliance scans on Arch
hosts report "Some compliance tools failed to install". This setup adds CIS-style
Level 1/Level 2 content for Arch (`scap/ssg-arch-ds.xml`) and serves it to agents.
[scap/README.md](scap/README.md) covers host setup, the arch-audit integration,
and how to change the rules.

### OpenSCAP on Ubuntu 26.04

The server image ships SCAP Security Guide content for Ubuntu 22.04 and 24.04
but not 26.04. `scap/ssg-ubuntu2604-ds.xml` is the ComplianceAsCode datastream
for Ubuntu 26.04 (SSG 0.1.83, CIS Level 1 Server and Workstation profiles). It
is mounted into the server, and Ubuntu 26.04 agents download it like the
built-in files.

## Installation

### Requirements

- Docker Engine with the Compose v2 plugin (`docker compose`)
- `openssl` to generate secrets
- A free host port (default `3000`)

### Steps

1. Create your `.env` from the template and lock down its permissions:

   ```bash
   cp .env.example .env
   chmod 600 .env
   ```

2. Generate secrets. Use hex: the passwords go into `DATABASE_URL`, so they
   must be URL-safe.

   ```bash
   for k in JWT_SECRET SESSION_SECRET AI_ENCRYPTION_KEY; do
     sed -i "s/^$k=CHANGE_ME$/$k=$(openssl rand -hex 64)/" .env
   done
   for k in POSTGRES_PASSWORD REDIS_PASSWORD; do
     sed -i "s/^$k=CHANGE_ME$/$k=$(openssl rand -hex 32)/" .env
   done
   ```

3. Set `CORS_ORIGIN` to every URL you will type in a browser to reach
   PatchMon (see [Access URLs](#access-urls-and-cors_origin)).

4. Check the config and start the stack:

   ```bash
   docker compose config -q && docker compose up -d
   ```

5. Wait until every service reports `healthy`:

   ```bash
   docker compose ps
   ```

   ```text
   NAME                 SERVICE    STATUS
   patchmon-database-1  database   Up 2 minutes (healthy)
   patchmon-guacd-1     guacd      Up 1 minute (healthy)
   patchmon-redis-1     redis      Up 2 minutes (healthy)
   patchmon-server-1    server     Up 1 minute (healthy)
   ```

6. Open the UI at one of your `CORS_ORIGIN` URLs, for example
   `http://<host-ip>:3000/`, and create the first admin account.

## Configuration

All settings live in `.env`. `.env.example` explains each one. These are the
ones you are most likely to change:

| Variable | Default | Notes |
| --- | --- | --- |
| `HOST_BIND_ADDRESS` | `0.0.0.0` | Use `127.0.0.1` when a local reverse proxy fronts PatchMon. |
| `HOST_PORT` | `3000` | Port on the host. Change it if 3000 is taken. |
| `PORT` | `3000` | Port inside the container. Leave it alone. |
| `CORS_ORIGIN` | `http://localhost:3000` | Comma-separated list of allowed browser URLs, with no spaces. |
| `TRUST_PROXY` | `false` | Set to `true` behind Traefik, Caddy or nginx. |
| `TZ` | `UTC` | Timezone for scheduled jobs and logs. |
| `PATCHMON_SERVER_TAG` | `2.1.6` | Read the [release notes](https://github.com/PatchMon/PatchMon/releases) before you bump it. |

For the full list, see the
[PatchMon environment variable reference](https://patchmon.net/docs/patchmon-operator-guide#patchmon-environment-variables-reference).

### Access URLs and `CORS_ORIGIN`

PatchMon rejects any request whose URL is not listed in `CORS_ORIGIN`. List
the scheme, host and port exactly as you type them in the browser:

```dotenv
CORS_ORIGIN=http://localhost:3000,http://<host-ip>:3000,http://<hostname>:3000
```

After you edit `.env`, recreate the containers. A plain `restart` does not
reload `env_file`.

```bash
docker compose up -d
```

## Usage

### View logs

```bash
docker compose logs -f server
```

### Stop and start

```bash
docker compose down     # stops and removes the containers, keeps the volumes
docker compose up -d
```

### Upgrade

1. Read the [release notes](https://github.com/PatchMon/PatchMon/releases).
2. [Back up the database](#back-up-the-database).
3. Bump `PATCHMON_SERVER_TAG` (and other tags if needed) in `.env` and
   `.env.example`.
4. Pull the new images and recreate the containers:

   ```bash
   docker compose pull && docker compose up -d
   ```

A new PostgreSQL **minor** version (for example 19.0 to 19.1) is an ordinary
image upgrade. A new **major** version cannot read the old data files, so it
needs a [major upgrade](#upgrade-postgresql-to-a-new-major-version).

### Upgrade PostgreSQL to a new major version

This is how the stack moved from PostgreSQL 17 to 18 and from 18 to 19. It
dumps the database, restores it into a new volume, and leaves the old volume
untouched until you are sure the upgrade worked. Example for 19 to 20:

1. Stop the server so nothing writes during the dump, then dump the database
   and the roles into `backups/`, which git ignores:

   ```bash
   docker compose stop server guacd
   install -d -m 700 backups
   ts=$(date +%Y%m%d-%H%M%S)
   docker compose exec -T database sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' \
     > "backups/patchmon_db-$ts.dump"
   docker compose exec -T database sh -c 'pg_dumpall -U "$POSTGRES_USER" --globals-only' \
     > "backups/globals-$ts.sql"
   chmod 600 backups/*
   ```

2. Set `POSTGRES_IMAGE_TAG` to the new major version in `.env` and
   `.env.example`. In `docker-compose.yml`, rename the `postgres19_data` volume
   to `postgres20_data` in both places. Check the new image's release notes for
   any change to its data path.

3. Start only the new, empty database and restore the dump into it in a single
   transaction:

   ```bash
   docker compose rm -sf database
   docker compose up -d --no-deps database
   docker compose exec -T database sh -c \
     'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --exit-on-error --single-transaction --no-owner --role="$POSTGRES_USER"' \
     < backups/patchmon_db-<timestamp>.dump
   docker compose exec -T database sh -c 'vacuumdb -U "$POSTGRES_USER" -d "$POSTGRES_DB" --analyze-only'
   ```

4. Compare the row counts per table with the old database, then start
   PatchMon. The server log should say `migrations: already up to date`.

   ```bash
   docker compose up -d
   docker compose logs server | grep -E 'migrations|database connected'
   ```

5. Once agents report and the UI works, remove the old volume:
   `docker volume rm patchmon_postgres19_data`.

### Back up the database

The `backup` service dumps the database every day at `BACKUP_TIME` (03:30
Europe/Athens by default) into `BACKUP_DIR` on the host and keeps
`BACKUP_KEEP_DAYS` days (14 by default). Each run writes two files, both
`chmod 600`:

| File | Content |
| --- | --- |
| `patchmon_db-YYYYmmdd-HHMMSS.dump` | The database, `pg_dump -Fc` (custom format, compressed). |
| `globals-YYYYmmdd-HHMMSS.sql` | The roles, `pg_dumpall --globals-only`. |

It runs on the same `postgres` image as the database, so `pg_dump` always
matches the server's major version. Before it keeps a dump, it checks that the
dump holds data for every table in the live database. A failed run leaves no
partial files and does not count as a backup. On first start, and whenever the
newest good backup is more than a day old, it backs up at once.

The settings are in the `Database backup` block of `.env`. `BACKUP_DIR` must
exist and be writable by `BACKUP_UID:BACKUP_GID`:

```bash
install -d -m 700 /mnt/ST8000VN004/backup/patchmon
```

Check that it works:

```bash
docker compose ps backup            # "healthy" while the newest backup is under 26 hours old
docker compose logs backup          # one "ok:" line per backup, with table count and size
docker compose exec backup patchmon-backup run    # back up now
```

The service turns `unhealthy` when no good backup is younger than 26 hours,
so a monitor that watches container health catches a missed day.

To restore a dump, follow steps 3 and 4 of
[Upgrade PostgreSQL to a new major version](#upgrade-postgresql-to-a-new-major-version):
start the database on an empty volume, then `pg_restore` the `.dump` file in a
single transaction.

> **Note:** `BACKUP_DIR` is on the same disk as the Docker volumes. It protects
> against a broken upgrade or deleted data, not against losing the disk. Copy
> it off the host if you need that.

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `{"code":"host_mismatch","error":"Host not allowed..."}` | The URL in your browser is not in `CORS_ORIGIN`. | Add the exact URL to `CORS_ORIGIN`, then run `docker compose up -d`. |
| `guacd` keeps restarting after the server restarts | `guacd` shares the server's network namespace. When the server's namespace goes away, `guacd` exits on purpose so its restart policy joins the new one. | Nothing to fix. It recovers on its own once the server is healthy. |
| The server never becomes `healthy` | It can't reach the database or Valkey, or a migration failed. | Check `docker compose logs server` and the database and `redis` (Valkey) health status. |

## Security notes

- The web UI is plain HTTP. With `HOST_BIND_ADDRESS=0.0.0.0` it is open to
  your whole LAN, and Docker-published ports bypass host firewalls such as
  ufw. For anything beyond a trusted LAN, put it behind a TLS reverse proxy,
  bind it to `127.0.0.1`, and set `TRUST_PROXY=true` and an `https://`
  `CORS_ORIGIN`.
- `guacd` shares the server's network namespace (PatchMon requires this), so
  it can also reach the `backend` network. The hardening settings in
  `docker-compose.yml` limit that risk.
- Never commit `.env`.

## Support

- PatchMon documentation: <https://patchmon.net/docs>
- PatchMon issues: <https://github.com/PatchMon/PatchMon/issues>

## License

This repository is licensed under the [BSD 3-Clause License](LICENSE).

The rules in `scap/` are adapted from the
[ComplianceAsCode](https://github.com/ComplianceAsCode/content) project, which is
also BSD-3-Clause. Its copyright notice is kept in [scap/NOTICE](scap/NOTICE).
They are not a CIS Benchmark and are not endorsed by the Center for Internet
Security.

PatchMon, PostgreSQL, Valkey and Guacamole are not part of this repository.
The compose file pulls their official images, and each one is covered by its
own upstream license. See the [PatchMon repository](https://github.com/PatchMon/PatchMon)
for PatchMon's license.
