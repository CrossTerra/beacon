#!/usr/bin/env bash
# Compare checked-out contract vectors with the pull request's base commit.
set -euo pipefail
if [ "$#" -ne 1 ]; then
	echo "usage: $0 BASE" >&2
	exit 2
fi
base=$(git rev-parse --verify "$1^{commit}")
cd "$(git rev-parse --show-toplevel)"
python3 - "$base" <<'PY'
import json
import pathlib
import subprocess
import sys

base = sys.argv[1]
directory = pathlib.Path('contracts')

def git(*args):
    return subprocess.check_output(['git', *args])

def previous(name):
    return json.loads(git('show', f'{base}:{directory}/{name}'))

def current(name):
    return json.loads((directory / name).read_bytes())

def entries(name, rows):
    result = {}
    for row in rows:
        if name == 'journal.json':
            key = row['body']['key']
        elif name == 'hashes.json':
            key = row['note']
        elif name == 'window-hashes.json':
            key = json.dumps(row['inputs'], sort_keys=True)
        elif name == 'answer-hashes.json':
            key = row['raw_json'] if row.get('reject') else json.dumps([row['question'], row['answers']], sort_keys=True)
        else:
            key = row['name']
        if key in result:
            raise ValueError(f'{name}: duplicate vector identity')
        # Compare JSON types too: Python otherwise treats false as equal to 0.
        result[key] = json.dumps(row, sort_keys=True)
    return result

def capability_rows(contract):
    rows = contract['capabilities']
    result = {row['name']: row for row in rows}
    if len(result) != len(rows):
        raise ValueError('capabilities.json: duplicate capability name')
    return result

def check_capabilities(old, new):
    before = capability_rows(old)
    after = capability_rows(new)
    removed = before.keys() - after.keys()
    if removed:
        raise ValueError(f'capabilities.json: removed capability names {", ".join(sorted(removed))}; increase format')
    for name, row in before.items():
        for field in ('calls', 'required_for_pairing', 'description'):
            # As with vectors, compare JSON types as well as values.
            if json.dumps(row[field], sort_keys=True) != json.dumps(after[name][field], sort_keys=True):
                raise ValueError(f'capabilities.json: changed {field} for {name}; increase format')

def check():
    after = current('manifest.json')['format']
    if type(after) is not int or after < 1:
        raise ValueError('format must be a positive integer')
    files = git('ls-tree', '--name-only', base, f'{directory}/').decode().splitlines()
    if f'{directory}/manifest.json' not in files:
        return  # Initial publication.
    before = previous('manifest.json')['format']
    if after < before:
        raise ValueError('format cannot decrease')
    if after > before:
        return
    for path in files:
        name = pathlib.Path(path).name
        if not name.endswith('.json') or name == 'manifest.json':
            continue
        old = previous(name)
        new = current(name)
        if name == 'capabilities.json':
            check_capabilities(old, new)
        if name == 'records.schema.json' and json.dumps(old, sort_keys=True) != json.dumps(new, sort_keys=True):
            raise ValueError(f'{name}: changed the record schema; increase format')
        if isinstance(old, list):
            old, new = entries(name, old), entries(name, new)
            if any(new.get(key) != row for key, row in old.items()):
                raise ValueError(f'{name}: changed or removed a vector; increase format')

try:
    check()
except (OSError, ValueError, KeyError, TypeError) as err:
    sys.exit(f'contract order: {err}')
print('contract order: ok')
PY
