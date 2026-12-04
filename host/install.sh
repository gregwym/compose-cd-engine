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
# The manually selected download is bootstrap input only, never boot-time code.
# All live capability and root code-tree checks precede filesystem writes.
"$PYTHON_BIN" -I "$SOURCE_DIR/cm_helper.py" install --deploy-root "$DEPLOY_PATH" \
    --projects-root "$PROJECTS_PATH" --test-project "$TEST_NAME" --test-directory "$TEST_PATH"
