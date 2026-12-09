"""Drive the X-QSO MCP server through a real MCP client over stdio.

    python mcp_server/smoke_test.py        (X-QSO must be running, or start_platform starts it)
"""

import asyncio
import json
import sys
from pathlib import Path

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

SERVER = Path(__file__).with_name('server.py')


def data(result):
    if getattr(result, 'isError', False) or getattr(result, 'is_error', False):
        raise AssertionError(result.content[0].text)
    sc = getattr(result, 'structuredContent', None) or getattr(result, 'structured_content', None)
    if sc is not None:
        return sc.get('result', sc) if isinstance(sc, dict) and set(sc) == {'result'} else sc
    return json.loads(result.content[0].text)


async def main():
    import os
    params = StdioServerParameters(command=sys.executable, args=[str(SERVER)], env=dict(os.environ))
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as s:
            await s.initialize()
            tools = (await s.list_tools()).tools
            prompts = (await s.list_prompts()).prompts
            print(f'{len(tools)} tools, {len(prompts)} prompts')
            call = lambda _tool, **a: s.call_tool(_tool, a)

            print('start_platform', data(await call('start_platform')))
            st = data(await call('get_status'))['summary']
            print('status: qber', st['quantum_channel']['qber'], 'state', st['key_blend']['state'],
                  'oqsi', st['security_score']['oqsi'])
            active = data(await call('list_drills'))['active']
            if active and active['status'] not in ('resolved', 'closed'):
                await call('end_drill')

            d = data(await call('start_drill', kind='fibre_tap'))
            print('drill', d['status'], '|', d['timeline'][1]['text'] if len(d['timeline']) > 1 else '')
            d = data(await call('run_drill_action', action='reroute'))
            print('action:', d['result'])
            d = data(await call('wait_for_drill', max_seconds=30))
            print('after wait:', d['status'], d['verification'], d['time_to_resolve_s'])
            assert d['status'] == 'resolved', d['checks']

            e = data(await call('explain_decision', sensitivity=5, threat_level=2))
            print('advisor:', e['recommendation'], e['confidence'])
            # Devices open only with their owners' passcodes: XQSO_PASSCODE_ALICE and XQSO_PASSCODE_VAULT.
            pa, pv = os.environ.get('XQSO_PASSCODE_ALICE'), os.environ.get('XQSO_PASSCODE_VAULT')
            if pa and pv:
                data(await call('sign_in_device', party='alice', passcode=pa))
                data(await call('sign_in_device', party='bob-vault', passcode=pv))
                f = data(await call('encrypt_file', text='Patient 4471 diagnosis: stable', name='mcp_note.txt'))
                back = data(await call('decrypt_file', file_id=f['file_id']))
                assert back['preview'] == 'Patient 4471 diagnosis: stable'
                print('file round trip ok:', f['configuration'], [c['label'] for c in back['checks']])
            else:
                r = await call('encrypt_file', text='x', name='x.txt')
                assert getattr(r, 'isError', False) or getattr(r, 'is_error', False), 'a locked device encrypted'
                print('file round trip skipped (set XQSO_PASSCODE_ALICE / _VAULT); locked device refused:',
                      r.content[0].text[:90])
            print('audit:', data(await call('verify_audit_log')))


asyncio.run(main())
