import json
import os
import stat
import subprocess
from itertools import islice
from pathlib import Path
from scanner import assess, error_row

# Static command: the file path is passed via an environment variable.
COMMAND = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()
$acl = Get-Acl -LiteralPath $env:ACCESSAUDIT_ITEM
$sid = [System.Security.Principal.SecurityIdentifier]
$rules = @($acl.GetAccessRules($true, $true, $sid) | ForEach-Object {
    [pscustomobject]@{
        sid = $_.IdentityReference.Value
        allow = ($_.AccessControlType -eq 'Allow')
        mask = [int]$_.FileSystemRights
        inherited = $_.IsInherited
        inherit_only = (($_.PropagationFlags -band 2) -ne 0)
    }
})
ConvertTo-Json -InputObject $rules -Compress
"""


def is_reparse(path):
    attrs = path.lstat().st_file_attributes
    return bool(attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def audit_folder(folder):
    if os.name != 'nt':
        raise ValueError('Live mode requires Windows. Use Demo mode.')
    if not folder.strip():
        raise ValueError('Enter a local folder path.')

    root = Path(folder).absolute()
    if str(root).startswith('\\\\') or not root.is_dir() or is_reparse(root):
        raise ValueError('Select a normal local folder, not a link or UNC path.')

    rows = []
    # Root plus at most 30 direct children; no recursive traversal.
    children = list(islice(root.iterdir(), 31))
    truncated = len(children) > 30

    for path in [root] + children[:30]:
        name = '.' if path == root else path.name
        try:
            if is_reparse(path):
                rows.append(error_row(name, 'Reparse point skipped'))
                continue

            env = dict(os.environ, ACCESSAUDIT_ITEM=str(path))
            result = subprocess.run(
                ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', COMMAND],
                env=env,
                capture_output=True,
                encoding='utf-8',
                errors='replace',
                timeout=12,
                check=True,
            )
            rules = json.loads(result.stdout)
            rows.append(assess(name, rules))
        except (OSError, subprocess.SubprocessError, ValueError, KeyError):
            rows.append(error_row(name, 'Could not read ACL'))

    return rows, truncated