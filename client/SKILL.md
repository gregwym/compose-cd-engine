---
name: nas-compose
description: Manage Docker Compose projects on the owner's Synology NAS through the Compose Deployer. Use for checking status/logs, restarting, updating images, editing compose.yaml/.env, creating projects, publishing to the tailnet, or setting up GitHub auto-deploy.
---

# NAS Compose projects

You do not have Docker or NAS access. Everything goes through `cdctl.py`, and the
owner approves with Face ID. Output is JSON.

## Read (always allowed once paired)

    python3 cdctl.py projects                       # status, images, ports, manageable, operate_until
    python3 cdctl.py logs <project> [--service s] [--tail 200]

## Operate (needs an operate grant for the project)

If `operate_until` is null, ask first and send the owner the `approval_url`:

    python3 cdctl.py request operate <project> --days 7 --wait

Then, without further approval:

    python3 cdctl.py read <project>                 # compose.yaml text and .env key names
    python3 cdctl.py restart <project> [service ...] --wait
    python3 cdctl.py start|stop|up <project> --wait
    python3 cdctl.py update <project> --wait        # pull + up; rolls back if unhealthy

## Change (one approval per change; the owner sees the diff)

Always `read` first and edit the current text; never write a compose.yaml from memory.

    python3 cdctl.py request change <project> --compose new.yaml --env-set KEY=VALUE --env-unset OLD --wait
    python3 cdctl.py request create <name> --compose compose.yaml --wait
    python3 cdctl.py request down <project> --wait
    python3 cdctl.py request serve <project> --https-port 8444 --target-port 8096 --wait
    python3 cdctl.py request trigger <project> --service web --repository owner/repo \
        --workflow .github/workflows/docker.yml --branch main --image ghcr.io/owner/repo --wait

Triggers (webhook / 30-minute polling updates; one approval each):

- pin (no `--tag`): pins one service to the signed `sha-<commit>` build of the branch head,
  editing compose.yaml/.env.
- pull (`--tag latest`): the files keep `image: <image>:<tag>`; every service running that
  image is pulled and recreated together (like Container Manager's update), and rolled back if
  unhealthy. With `--source github` (default) the tag's image must be Cosign-signed by the
  workflow on the branch. With `--source registry` (upstream images, e.g. RSSHub, RustDesk)
  there is no signature, only the tag.

      python3 cdctl.py request trigger <project> --repository owner/repo \
          --workflow .github/workflows/docker.yml --branch main --image ghcr.io/owner/repo --tag latest --wait
      python3 cdctl.py request trigger rsshub --source registry --image diygod/rsshub --tag latest --wait

## Manage (one approval per project, reusable)

    python3 cdctl.py request read --permanent --wait
    python3 cdctl.py request manage <project> --permanent --wait     # boundary derived from its files
    python3 cdctl.py request manage <project> --permanent --compose new.yaml --wait   # widen for new.yaml
    python3 cdctl.py request elevated <project> --seconds 900 --wait
    python3 cdctl.py exec --wait <project> <full-container-id> cmd args...   # ids from diagnose

Under manage, `request change|create|down` and all lifecycle actions run immediately as jobs.
`boundary_exceeded` lists what is missing (a host path, another project's network/volume, a
host feature): ask the owner with `request manage --compose`. `policy` is never approvable.

## One-shot operations

Use `request ops` for an import, migration, or diagnosis in a separate container.
Every job needs its own owner approval, including when you already have manage access.

    python3 cdctl.py request ops media-copy --spec job.json --wait
    python3 cdctl.py status REQUEST_ID --wait
    python3 cdctl.py job JOB_ID --wait
    python3 cdctl.py cancel REQUEST_OR_JOB_ID

Example `job.json`:

```json
{
  "image": "docker.io/library/alpine:3.21",
  "argv": ["sh", "-c", "cp /input/sample /output/sample"],
  "mounts": [
    {"source": "/volume2/data/input", "target": "/input", "mode": "ro"},
    {"source": "/volume2/data/output", "target": "/output", "mode": "rw"}
  ],
  "network": "none",
  "timeout": 1800
}
```

- Use public Docker Hub or GHCR images. The gateway pins the image to the Docker server's
  platform digest before approval. The owner sees the digest and complete argv after signing in.
- Include the executable in `argv[0]`. It replaces the image's default ENTRYPOINT.
  A shell runs only when explicitly included in argv. Do not put credentials in argv.
- Each bind mount requires an absolute normalized source, target, and explicit `ro` or `rw`.
  Sources must exist. System paths, Docker sockets, and Deployer data remain forbidden.
  Symlinks outside PROJECTS_ROOT cannot be checked, as with manage boundaries.
  Readonly mounts exclude nested host mounts so older kernels cannot expose writable submounts.
  List any needed nested mount as its own explicit source/target/mode.
- `network` defaults to `none`. An existing ordinary bridge network can be approved for this job.
  Its ID is fixed in the request. Host networking and Deployer networks are forbidden.
- `timeout` defaults to 1800 seconds and accepts 1 through 86400 seconds.
  Optional `user` is `uid:gid`. Optional `workdir` is an absolute container path.
  Other settings, including environment variables, raw Docker flags, and port publishing, are unsupported.
- The gateway saves the real exit code and redacted last 64 KiB of logs before removing
  the container and its anonymous volumes. `truncated` reports discarded log bytes.
  Explicit bind outputs survive cleanup. No Compose project or host work directory is created.
- Read `exit_code`, `timed_out`, `cancelled`, `cleaned_up`, and `cleanup_error` in the job result.
  Temporary Docker/log errors keep the job recoverable and cancellable while observing the same container.
  An identity mismatch fails with the retained container ID and error, even after exit zero.
- Cancel only your own job. The owner can also cancel from the authenticated recent-jobs page.
  Disconnecting the CLI stops observation, not the server job. Repeated cancel returns the same job.
- Restart recovery observes the same container and never retries a start attempt.
  `ops_interrupted` with a null exit code means the outcome is unavailable. Check outputs before submitting another job.
  When the whole Deployer is stopped, its timeout is not enforced until recovery.
  Cancellation and failure do not undo partial writes or external effects.

## Rules

- Tell the owner what you are asking for and why, then give them the `approval_url`.
- Job results: `success`, `rolled_back` (change failed health checks, files restored),
  `failed`, `stale` (someone changed the project in Container Manager; `read` again and
  re-propose), `unknown` (the gateway restarted; check `projects`, do not retry blindly).
- `policy` errors (privileged, docker.sock, system paths, host PID, `build:`, the deployer) cannot be approved;
  explain them to the owner instead of trying variations.
- `.env` values are never shown to you; pass secrets only via `--env-set` when the owner gives them.
- Do not use `down` to "restart" something; use `restart` or `up`.
- On Synology, inherit the default `db` log driver; do not add `json-file` or its rotation options.
  `cm_logging` means the log requirement was not met. Explain the error instead of disabling
  the guard or reporting success because the containers run. Existing containers with a different
  driver need an approved recreation; restart cannot change their driver.
- A `failed` result with `rollback_error` means restoration could not be verified; report both
  errors. The log guard does not automatically register projects in Container Manager.
