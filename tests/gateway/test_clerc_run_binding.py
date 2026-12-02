"""X-Clerc-Run on POST /v1/chat/completions: validated at the door, carried by the admission, bound while the turn executes."""
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from clerc_hardening import run_binding
from gateway.session_api_turn import api_execution

KEY = 'clerc-run-binding-key-long-enough'


async def _turn(api, owner, headers, session='tenant-1', text='hello'):
    seen = {}

    async def handle(event):
        from gateway.session_results import execution_result
        seen['prepared'] = (api_execution.get() or {}).get('clerc_run')
        seen['bound'] = run_binding.current()
        execution_result.get()['result'] = {'final_response': 'ok', 'messages': []}
        return 'ok'

    owner.runner._handle_message = handle
    api._api_key = KEY
    app = web.Application()
    app.router.add_post('/v1/chat/completions', api._handle_chat_completions)
    async with TestClient(TestServer(app)) as client:
        response = await client.post('/v1/chat/completions', json={'messages': [{'role': 'user', 'content': text}]},
                                     headers={'Authorization': 'Bearer ' + KEY, 'X-Hermes-Session-Id': session, **headers})
        assert response.status == 200, await response.text()
    rows = owner.persistence.admissions.list(session_id=session, pending_only=False)
    return seen, rows[-1].payload['api_turn_v1']


@pytest.mark.asyncio
async def test_a_valid_run_token_rides_the_admission_and_is_bound_while_the_turn_executes(api, owner):
    seen, payload = await _turn(api, owner, {'X-Clerc-Run': 'run-42_A'})
    assert payload['clerc_run'] == 'run-42_A'
    assert seen == {'prepared': 'run-42_A', 'bound': 'run-42_A'}
    assert run_binding.current() is None  # nothing leaks to the next turn of the drain


@pytest.mark.asyncio
@pytest.mark.parametrize('raw', ['has space', 'a' * 129, 'semi;colon', 'é', ''])
async def test_an_invalid_run_token_is_dropped_and_the_turn_still_runs_unbound(api, owner, raw):
    seen, payload = await _turn(api, owner, {'X-Clerc-Run': raw})
    assert 'clerc_run' not in payload
    assert seen == {'prepared': None, 'bound': None}


@pytest.mark.asyncio
async def test_a_turn_without_the_header_is_unbound(api, owner):
    seen, payload = await _turn(api, owner, {})
    assert 'clerc_run' not in payload and seen == {'prepared': None, 'bound': None}


@pytest.mark.asyncio
async def test_two_sessions_keep_their_own_tokens(api, owner):
    first, _ = await _turn(api, owner, {'X-Clerc-Run': 'run-A'}, session='tenant-a')
    second, _ = await _turn(api, owner, {'X-Clerc-Run': 'run-B'}, session='tenant-b')
    assert (first['bound'], second['bound']) == ('run-A', 'run-B')
