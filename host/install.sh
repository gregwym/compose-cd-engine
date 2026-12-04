#!/bin/sh
# Run manually as root on DSM. No downloads, package installs or service registration.
set -eu
[ "$(id -u)" = 0 ] || { echo 'host_root_required' >&2; exit 1; }
[ "$#" = 4 ] || { echo 'usage: install.sh DEPLOY_ROOT PROJECTS_ROOT TEST_PROJECT TEST_DIRECTORY' >&2; exit 1; }
DEPLOY_PATH=$1
PROJECTS_PATH=$2
TEST_NAME=$3
TEST_PATH=$4
SOURCE_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
PYTHON_BIN=$(command -v python3)
"$PYTHON_BIN" -I -c 'import sys; sys.exit(sys.version_info < (3, 8))'
# All live capability checks precede filesystem writes.
"$PYTHON_BIN" -I "$SOURCE_DIR/cm_helper.py" probe --deploy-root "$DEPLOY_PATH" \
    --projects-root "$PROJECTS_PATH" --test-project "$TEST_NAME" --test-directory "$TEST_PATH"
"$PYTHON_BIN" -I - "$SOURCE_DIR/cm_helper.py" "$DEPLOY_PATH" <<'PY'
import os
from pathlib import Path
import sys
import tempfile
source, root = Path(sys.argv[1]), Path(sys.argv[2])
for relative, mode in (('host', 0o700), ('run', 0o755), ('run/cm', 0o755)):
    path = root / relative
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        raise SystemExit('unsafe_install_path')
target = root / 'host/cm_helper.py'
if target.is_symlink() or (target.exists() and (not target.is_file() or target.stat().st_nlink != 1)):
    raise SystemExit('unsafe_install_path')
for relative, mode in (('host', 0o700), ('run', 0o755), ('run/cm', 0o755)):
    path = root / relative
    path.mkdir(exist_ok=True)
    os.chown(path, 0, 0)
    path.chmod(mode)
if source.resolve() != target.resolve():
    with tempfile.NamedTemporaryFile(dir=str(target.parent), delete=False) as staged:
        staged.write(source.read_bytes())
    os.replace(staged.name, target)
os.chown(target, 0, 0)
target.chmod(0o700)
print('installed: ' + str(target))
print('python: ' + sys.executable)
PY
