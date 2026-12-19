import csv
import io

BROAD = {
    'S-1-1-0': 'Everyone',
    'S-1-5-11': 'Authenticated Users',
    'S-1-5-32-545': 'BUILTIN Users',
}

# Selected file-system access-mask bits.
WRITE = 0x2 | 0x4 | 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000
READ = 0x1 | 0x80000000


def assess(name, rules):
    risk = 'No flag'
    matches = []

    for rule in rules:
        if rule['sid'] not in BROAD or not rule['allow']:
            continue
        if rule.get('inherit_only', False):
            continue

        mask = int(rule['mask']) & 0xffffffff
        group = BROAD[rule['sid']]
        origin = 'inherited' if rule.get('inherited') else 'explicit'

        if mask & WRITE:
            risk = 'High'
            matches.append(f'{group}: write/control ({origin})')
        elif mask & READ:
            if risk != 'High':
                risk = 'Medium'
            matches.append(f'{group}: read/list ({origin})')

    if not rules:
        risk = 'Review'

    advice = {
        'High': 'Review broad write/control grants with the owner.',
        'Medium': 'Review whether broad read/list access is needed.',
        'No flag': 'No selected broad allow rule matched.',
        'Review': 'No readable rules; inspect the ACL manually.',
    }

    return {
        'Item': name,
        'Risk': risk,
        'Evidence': '; '.join(matches) or 'No matched rule',
        'Recommendation': advice[risk],
    }


def error_row(name, reason):
    return {
        'Item': name,
        'Risk': 'Review',
        'Evidence': reason,
        'Recommendation': 'Inspect manually; scan was incomplete.',
    }


def csv_report(rows):
    output = io.StringIO()
    writer = csv.DictWriter(
        output,
        fieldnames=['Item', 'Risk', 'Evidence', 'Recommendation']
    )
    writer.writeheader()

    for row in rows:
        # Prevent spreadsheet formulas in user-controlled filenames.
        clean = {}
        for key, value in row.items():
            s = str(value)
            if (
                s.lstrip().startswith(('=', '+', '-', '@'))
                or s.startswith(('\t', '\r', '\n'))
            ):
                clean[key] = "'" + s
            else:
                clean[key] = s
        writer.writerow(clean)

    return output.getvalue()