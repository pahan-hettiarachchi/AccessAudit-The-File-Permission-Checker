import json
from pathlib import Path
import streamlit as st
from scanner import assess, csv_report
from windows_acl import audit_folder

st.set_page_config(page_title='AccessAudit', layout='wide')
st.title('AccessAudit | File Permission Security Auditor')
st.caption('Read-only ACL review. Findings are not effective access checks.')

mode = st.radio('Mode', ['Demo (fictional)', 'Live Windows audit'])

if mode == 'Live Windows audit':
    folder = st.text_input('Local folder path', '')
    allowed = st.checkbox('I own this folder or have permission to audit it.')
else:
    folder = ''
    allowed = True

if st.button('Audit permissions', type='primary', disabled=not allowed):
    st.session_state.pop('result', None)
    try:
        if mode.startswith('Demo'):
            path = Path(__file__).with_name('demo.json')
            samples = json.loads(path.read_text(encoding='utf-8'))
            rows = [assess(x['name'], x['rules']) for x in samples]
            truncated = False
            source = 'Fictional demo'
        else:
            with st.spinner('Reading Windows ACLs...'):
                rows, truncated = audit_folder(folder)
            source = 'Windows ACL audit'

        st.session_state['result'] = (source, rows, truncated)
    except (OSError, ValueError) as error:
        st.error(str(error))

if 'result' in st.session_state:
    source, rows, truncated = st.session_state['result']
    st.subheader(source)

    if truncated:
        st.warning('Only the first 30 direct children were checked.')

    for col, label in zip(st.columns(4), ['High', 'Medium', 'No flag', 'Review']):
        col.metric(label, sum(r['Risk'] == label for r in rows))

    st.dataframe(rows, hide_index=True, use_container_width=True)
    st.download_button(
        'Export CSV',
        csv_report(rows),
        'accessaudit_report.csv',
        'text/csv'
    )