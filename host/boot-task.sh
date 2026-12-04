# Paste this WHOLE script into the root DSM boot task, not a command that loads it.
# Use the interpreter path printed by install.sh; adjust the four project arguments.
/usr/bin/python3 -I - \
    --deploy-root /volume1/docker/deployer --projects-root /volume1/docker \
    --test-project cm-helper-test --test-directory /volume1/docker/cm-helper-test <<'PY'
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

if os.geteuid() != 0:
    raise SystemExit('host_root_required')
path = Path('/usr/local/libexec/compose-cd-cm-helper/cm_helper.py')
if path.resolve() != path:
    raise SystemExit('unsafe_code_path')
for entry in (*reversed(path.parents), path):
    try:
        info = entry.lstat()
    except OSError:
        raise SystemExit('unsafe_code_path') from None
    valid = (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 if entry == path
             else stat.S_ISDIR(info.st_mode))
    if not valid or info.st_uid != 0 or info.st_mode & 0o022:
        raise SystemExit('unsafe_code_path')
    try:
        acl = subprocess.run(['/usr/syno/bin/synoacltool', '-get', str(entry)],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        raise SystemExit('code_acl_check_failed') from None
    if not re.fullmatch(rb"\s*\(synoacltool\.c,\s*\d+\)\s*It's Linux mode\s*", acl.stdout):
        raise SystemExit('unsafe_code_acl')

# Everything above runs from the protected DSM task body, before loading the file.
process = subprocess.Popen([sys.executable, '-I', str(path), 'serve', *sys.argv[1:]],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, start_new_session=True)
print(json.dumps({'status': 'start_requested', 'pid': process.pid}))
PY
