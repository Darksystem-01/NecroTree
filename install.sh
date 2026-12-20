#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
bin_dir="${HOME}/.local/bin"
launcher="${bin_dir}/necro"

mkdir -p "$bin_dir"
if [[ -e "$launcher" && ! -L "$launcher" ]]; then
  printf 'Existing non-symlink blocks installation: %s\n' "$launcher" >&2
  exit 1
fi
ln -sfn "$project_dir/necro.py" "$launcher"
chmod u+x "$project_dir/necro.py"

case ":${PATH}:" in
  *":${bin_dir}:"*) ;;
  *) printf 'Add this to your shell profile: export PATH="%s:$PATH"\n' "$bin_dir" ;;
esac
printf 'Installed: %s\n' "$launcher"
printf 'Run `necro doctor` to check optional AD tools.\n'
