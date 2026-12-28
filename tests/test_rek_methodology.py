"""Offline tests for displaying saved histories; no research execution."""
from contextlib import closing
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rek_agent.methodology import MethodologyStore, accepted_response, safe, workspace_root
from rek_agent import web


class MethodologyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = MethodologyStore(self.root)
        self.write('htb_auth/challenges_catalog.json', [
            {'id': 1, 'name': 'Fixture One', 'category_name': 'Web'},
            {'id': 2, 'name': 'Empty Challenge'},
        ])
        self.write('htb_machine_catalog_page1.json', {'data': [{'id': 1, 'name': 'Fixture Machine'}]})
        self.run = self.root / 'runs/fixture-one-1/run-a'
        self.run.mkdir(parents=True)
        with closing(sqlite3.connect(self.run / 'control.db')) as db, db:
            db.execute('CREATE TABLE runs (id TEXT, target TEXT, state TEXT, created REAL)')
            db.execute('INSERT INTO runs VALUES (?, ?, ?, ?)', ('a', 'fixture.invalid', 'completed', 100))
        with closing(sqlite3.connect(self.run / 'graph.db')) as db, db:
            db.execute('CREATE TABLE events (id TEXT, kind TEXT, data TEXT, task_id TEXT, created REAL)')
            for i in range(8):
                db.execute('INSERT INTO events VALUES (?, ?, ?, ?, ?)', (f'e{i}', 'record_review', json.dumps({'observation': f'Saved sample {i}', 'rationale': 'The record was incomplete.' if i == 0 else None, 'next_step': 'Check the next saved record.' if i == 0 else None}), 'task-a', 110 + i))
            db.execute('CREATE TABLE exchanges (id TEXT, tool TEXT, request TEXT, response TEXT, response_sha256 TEXT, task_id TEXT, created REAL)')
            db.execute('INSERT INTO exchanges VALUES (?, ?, ?, ?, ?, ?, ?)', ('x', 'fixture_reader', json.dumps({'url': 'https://fixture.invalid/?token=sensitive', 'headers': {'Authorization': 'secret-auth'}}), json.dumps({'status': 200, 'body_preview': 'HTB{synthetic_value}'}), 'saved-digest', 'task-a', 130))
        self.write('labs/fixture-one-1/last_attempt.json', {'name': 'Fixture One', 'run_dir': str(self.run), 'flag': 'HTB{synthetic_value}', 'solved': True, 'timestamp': 500, 'flag_api_responses': [{'http_status': 200, 'platform_status': 'accepted', 'timestamp': 140}]})

    def write(self, relative, data):
        file = self.root / relative
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(json.dumps(data))
        return file

    def test_complete_catalog_keeps_types_and_missing_histories(self):
        entries = {e['key']: e for e in self.store.catalog()['items']}
        self.assertEqual(set(entries), {'challenge-1', 'challenge-2', 'machine-1'})
        self.assertEqual(entries['challenge-1']['attempts'], 1)
        self.assertFalse(entries['challenge-2']['has_records'])
        detail = self.store.detail('challenge-2')
        self.assertEqual(len(detail['steps']), 3)
        self.assertEqual(len({s['id'] for s in detail['steps']}), 3)
        self.assertTrue(all(s['captured'] == 'Not recorded' for s in detail['steps']))

    def test_explicit_decisions_and_next_steps_only(self):
        detail = self.store.detail('challenge-1')
        first = next(s for s in detail['steps'] if s['source'] and s['source']['locator'] == 'events/e0')
        self.assertEqual(first['rationale'], 'The record was incomplete.')
        self.assertEqual(first['next_step'], 'Check the next saved record.')
        self.assertEqual(first['task_id'], 'task-a')
        second = next(s for s in detail['steps'] if s['source'] and s['source']['locator'] == 'events/e1')
        self.assertEqual(second['rationale'], 'Not recorded')
        self.assertEqual(second['next_step'], 'Not recorded')

    def test_flag_observation_and_verification_have_own_timestamps(self):
        detail = self.store.detail('challenge-1')
        observed = next(s for s in detail['steps'] if s['kind'] == 'flag_observed')
        verified = next(s for s in detail['steps'] if s['kind'] == 'verification')
        self.assertEqual(observed['timestamp'], 130)
        self.assertEqual(verified['timestamp'], 140)
        self.assertEqual(verified['elapsed_seconds'], 40)
        output = json.dumps(detail)
        for secret in ('synthetic_value', 'secret-auth', 'sensitive'):
            self.assertNotIn(secret, output)

    def test_http_success_does_not_prove_acceptance(self):
        for response in ({'http_status': 200}, {'http_status': 200, 'message': 'Incorrect flag'}, {'platform_status': False, 'message': 'Flag accepted'}, {'message': 'Flag accepted? No.'}):
            self.assertFalse(accepted_response(response))
        self.assertTrue(accepted_response({'platform_status': 'accepted'}))
        self.assertTrue(accepted_response({'message': 'Correct flag!'}))

    def test_rejected_submission_keeps_missing_verification_milestone(self):
        self.write('labs/fixture-one-1/last_attempt.json', {'run_dir': str(self.run), 'solved': True, 'flag_api_responses': [{'http_status': 200, 'message': 'Incorrect flag'}]})
        detail = self.store.detail('challenge-1')
        self.assertFalse(any(s['outcome'] == 'Accepted by the platform' for s in detail['steps']))
        self.assertTrue(any(s['title'] == 'Flag verification' and not s['source'] for s in detail['steps']))

    def test_summary_timestamp_is_not_discovery_or_verification_time(self):
        self.write('labs/fixture-only-3/last_attempt.json', {'flag': 'HTB{summary_only}', 'solved': True, 'timestamp': 600, 'flag_api_responses': [{'platform_status': True}]})
        detail = self.store.detail('challenge-3')
        self.assertIsNone(detail['started'])
        self.assertIsNone(next(s['timestamp'] for s in detail['steps'] if s['kind'] == 'flag_observed'))
        self.assertIsNone(next(s['timestamp'] for s in detail['steps'] if s['kind'] == 'verification'))

    def test_catalog_completed_alone_is_not_verification(self):
        self.write('catalog.json', {'solved_ids': [2]})
        detail = self.store.detail('challenge-2')
        self.assertTrue(detail['challenge']['catalog_completed'])
        self.assertFalse(any(s['kind'] == 'verification' for s in detail['steps']))

    def test_attempts_are_separate_and_unknown_ids_rejected(self):
        other = self.root / 'runs/fixture-one-1/run-b'
        other.mkdir()
        self.write('runs/fixture-one-1/run-b/report.json', {'findings': [{'id': 'b', 'title': 'Different attempt'}]})
        attempts = self.store.detail('challenge-1')['attempts']
        self.assertEqual(len(attempts), 2)
        a = next(x for x in attempts if x['label'] == 'run-a')
        self.assertNotIn('Different attempt', json.dumps(self.store.detail('challenge-1', a['key'])))
        with self.assertRaises(KeyError):
            self.store.detail('challenge-1', '../../outside')
        with self.assertRaises(KeyError):
            self.store.evidence('challenge-1', a['key'], '/etc/passwd')

    def test_notes_keep_source_order_and_fenced_headings_are_not_steps(self):
        note = self.root / 'labs/fixture-one-1/SOLUTION.md'
        note.write_text('# Beginning\nSaved context.\n# Observation\nCaptured output.\n```text\n# Not a step\nopaque code\n```\n# Verification\nRecorded summary.\n')
        notes = next(a for a in self.store.detail('challenge-1')['attempts'] if a['label'] == 'Saved notes')
        detail = self.store.detail('challenge-1', notes['key'])
        rows = [s for s in detail['steps'] if s['kind'] == 'notes']
        self.assertEqual([s['title'] for s in rows], ['Beginning', 'Observation', 'Verification'])
        self.assertTrue(all(s['timestamp'] is None and s['rationale'] == 'Not recorded' for s in rows))
        self.assertNotIn('opaque code', json.dumps(detail))

    def test_evidence_resolves_to_the_selected_record(self):
        detail = self.store.detail('challenge-1')
        step = next(s for s in detail['steps'] if s['kind'] == 'capture')
        evidence = self.store.evidence('challenge-1', detail['attempt'], step['source']['id'])
        self.assertEqual(evidence['source']['locator'], 'exchanges/x')
        self.assertEqual(evidence['record']['response_sha256'], 'saved-digest')

    def test_read_only_files_unchanged(self):
        def snapshot():
            return {str(f.relative_to(self.root)): hashlib.sha256(f.read_bytes()).hexdigest() for f in self.root.rglob('*') if f.is_file()}
        before = snapshot()
        self.store.catalog(); self.store.detail('challenge-1')
        self.assertEqual(before, snapshot())

    def test_wal_records_are_visible_without_opening_original_database(self):
        path = self.run / 'graph.db'
        writer = sqlite3.connect(path)
        self.addCleanup(writer.close)
        writer.execute('PRAGMA journal_mode=WAL')
        writer.execute('PRAGMA wal_autocheckpoint=0')
        writer.execute('INSERT INTO events VALUES (?, ?, ?, ?, ?)', ('wal-record', 'saved_update', '{}', None, 150))
        writer.commit()
        before = {str(f): f.read_bytes() for f in self.run.iterdir() if f.is_file()}
        original_connect = sqlite3.connect
        def connect_snapshot(database, **kwargs):
            self.assertNotIn(str(self.root), str(database))
            return original_connect(database, **kwargs)
        with patch('rek_agent.methodology.sqlite3.connect', side_effect=connect_snapshot):
            detail = self.store.detail('challenge-1')
        self.assertTrue(any(s['source'] and s['source']['locator'] == 'events/wal-record' for s in detail['steps']))
        self.assertEqual(before, {str(f): f.read_bytes() for f in self.run.iterdir() if f.is_file()})

    def test_malformed_and_external_sources_do_not_escape_workspace(self):
        self.write('catalog.json', [])
        self.write('labs/fixture-only-3/last_attempt.json', {'run_dir': None})
        self.write('labs/fixture-only-3/last_attempt_bad.json', {'run_dir': {'bad': 'type'}})
        with tempfile.TemporaryDirectory() as outside:
            external = Path(outside) / 'external-4'; external.mkdir()
            (external / 'SOLUTION.md').write_text('Private external record')
            (self.root / 'labs/external-4').symlink_to(external, target_is_directory=True)
            self.assertNotIn('challenge-4', {i['key'] for i in self.store.catalog()['items']})
            self.assertIsNone(self.store.inside(external))
        self.store.detail('challenge-3')

    def test_engine_start_is_a_recorded_start_when_control_is_absent(self):
        (self.run / 'control.db').unlink()
        with closing(sqlite3.connect(self.run / 'graph.db')) as db, db:
            db.execute('INSERT INTO events VALUES (?, ?, ?, ?, ?)', ('start', 'engine_start', '{}', None, 99))
        self.assertEqual(self.store.detail('challenge-1')['started'], 99)

    def test_redacts_nested_and_string_credentials(self):
        result = json.dumps(safe({'headers': {'Cookie': 's1', 'Authorization': 's2'}, 'body_preview': '{"password":"s3", "access_token":"s4"}', 'token': 's5', 'flag': 's6'}))
        for value in ('s1', 's2', 's3', 's4', 's5', 's6'):
            self.assertNotIn(value, result)


    def add_context(self):
        with closing(sqlite3.connect(self.run / 'graph.db')) as db, db:
            db.execute('CREATE TABLE tasks (id TEXT, goal TEXT, result TEXT, status TEXT, updated REAL)')
            db.execute('INSERT INTO tasks VALUES (?, ?, ?, ?, ?)', ('task-a', 'Compare the saved sample with its baseline.', json.dumps({'summary': 'The saved sample was reviewed.', 'analysis': 'PRIVATE_TRACE', 'password': 'TASK_SECRET'}), 'completed', 180))
            db.execute('CREATE TABLE experiments (id TEXT, name TEXT, status TEXT, verdict TEXT, task_id TEXT, rationale TEXT, next_step TEXT, baseline_evidence_id TEXT, test_evidence_id TEXT, hypothesis_id TEXT, created REAL, updated REAL)')
            db.execute('INSERT INTO experiments VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', ('ex', 'Compare sample records', 'completed', 'confirmed', 'task-a', 'The saved comparison matched.', 'Review the stored confirmation.', 'unavailable', 'x', 'h', 131, 132))
            db.execute('CREATE TABLE hypotheses (id TEXT, statement TEXT, status TEXT, task_id TEXT, created REAL)')
            db.execute('INSERT INTO hypotheses VALUES (?, ?, ?, ?, ?)', ('h', 'The two samples match.', 'confirmed', 'task-a', 125))
            db.execute('CREATE TABLE findings (id TEXT, title TEXT, status TEXT, verification TEXT, evidence_id TEXT, task_id TEXT, created REAL)')
            db.execute('INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?)', ('f', 'Sample match recorded', 'verified', 'verified', 'x', 'task-a', 133))

    def test_details_include_exact_task_context_without_attributing_later_result(self):
        self.add_context()
        d = self.store.detail('challenge-1')
        first = next(x for x in d['steps'] if x['source'] and x['source']['locator'] == 'events/e1')
        p = first['presentation']
        context = d['task_contexts'][p['task_context_id']]
        self.assertEqual(context['objective'], 'Compare the saved sample with its baseline.')
        self.assertEqual(context['result'], 'Summary: The saved sample was reviewed.')
        self.assertEqual(context['updated'], 180)
        self.assertEqual(p['significance'], 'Not recorded')
        self.assertEqual(p['next_decision'], 'Not recorded')
        self.assertEqual(p['linkage'], 'Not recorded')
        self.assertNotIn('PRIVATE_TRACE', json.dumps(d))
        self.assertNotIn('TASK_SECRET', json.dumps(d))
        link = next(x for x in p['links'] if x['relation'] == 'task_id')
        record = self.store.evidence('challenge-1', d['attempt'], link['source']['id'])
        self.assertEqual(record['source']['locator'], 'tasks/task-a')

    def test_solved_path_uses_explicit_outcomes_and_preserves_all_steps(self):
        self.add_context()
        d = self.store.detail('challenge-1')
        milestones = [s for s in d['steps'] if s['id'] in d['solved_path']['step_ids']]
        self.assertEqual([s['kind'] for s in milestones], ['start', 'hypotheses', 'capture', 'flag_observed', 'experiments', 'findings', 'verification', 'task_result'])
        self.assertTrue(d['solved_path']['verification_recorded'])
        self.assertEqual(sum(s['kind'] == 'capture' for s in milestones), 1)
        self.assertFalse(any(s['kind'] == 'event' for s in milestones))
        self.assertTrue(any(s['kind'] == 'capture' for s in d['steps']))
        self.assertEqual([s['number'] for s in milestones], sorted(s['number'] for s in milestones))

    def test_rejected_inconclusive_and_just_completed_are_not_breakthroughs(self):
        self.add_context()
        for status, verdict in [('completed', ''), ('completed', 'inconclusive'), ('failed', 'confirmed'), ('rejected', 'positive')]:
            with closing(sqlite3.connect(self.run / 'graph.db')) as db, db:
                db.execute('UPDATE experiments SET status=?, verdict=?', (status, verdict))
            d = self.store.detail('challenge-1')
            row = next(s for s in d['steps'] if s['kind'] == 'experiments')
            self.assertIsNone(row['milestone'])
            self.assertNotIn(row['id'], d['solved_path']['step_ids'])
        with closing(sqlite3.connect(self.run / 'graph.db')) as db, db:
            db.execute("UPDATE findings SET verification='unverified'")
        self.assertEqual(next(s for s in self.store.detail('challenge-1')['steps'] if s['kind']=='findings')['story']['badge'], 'Unclear confirmation')

    def test_explicit_evidence_refs_resolve_and_unavailable_refs_stay_missing(self):
        self.add_context()
        d = self.store.detail('challenge-1')
        row = next(s for s in d['steps'] if s['kind'] == 'experiments')
        links = {l['relation']: l for l in row['presentation']['links']}
        self.assertEqual(links['test_evidence_id']['source']['locator'], 'exchanges/x')
        target = next(s for s in d['steps'] if s['id'] == links['test_evidence_id']['step_id'])
        self.assertEqual(target['kind'], 'capture')
        self.assertEqual(links['hypothesis_id']['source']['locator'], 'hypotheses/h')
        self.assertIn('Not recorded', row['presentation']['missing_links'][0])
        self.assertEqual(len(row['presentation']['missing_links']), 1)
        self.assertEqual(row['timestamp'], 132)
        self.assertIn('Updated: 1970-', row['presentation']['observation'])
        observation = next(s for s in d['steps'] if s['kind'] == 'flag_observed')
        self.assertEqual(next(l for l in observation['presentation']['links'] if l['relation']=='exchange_id')['step_id'], target['id'])

    def test_proven_route_is_a_milestone_but_tool_status_is_not(self):
        with closing(sqlite3.connect(self.run / 'graph.db')) as db, db:
            for ident, kind, status in [('route-ok', 'route_state', 'proven'), ('route-no', 'route_state', 'blocked'), ('tool-ok', 'tool_result', 'proven')]:
                db.execute('INSERT INTO events VALUES (?, ?, ?, ?, ?)', (ident, kind, json.dumps({'title': 'Recorded sample route', 'status': status, 'evidence_ids': ['x']}), 'task-a', 134))
        d = self.store.detail('challenge-1')
        events = {s['source']['locator']: s for s in d['steps'] if s['source']}
        self.assertEqual(events['events/route-ok']['milestone'], 'Recorded status: proven')
        self.assertIsNone(events['events/route-no']['milestone'])
        self.assertIsNone(events['events/tool-ok']['milestone'])
        self.assertEqual(d['solved_path']['intermediate_milestones'], 1)
        self.assertEqual(events['events/route-ok']['presentation']['links'][-1]['source']['locator'], 'exchanges/x')

    def test_report_fallback_context_and_milestones_work_for_another_challenge(self):
        self.write('runs/second-2/run-b/report.json', {
            'tasks': [{'id': 'task-b', 'goal': 'Review another saved sample', 'result': 'Reviewed', 'status': 'completed'}],
            'findings': [{'id': 'f2', 'title': 'Second sample confirmed', 'status': 'verified', 'verification': 'verified', 'task_id': 'task-b', 'evidence_id': 'x'}]})
        d = self.store.detail('challenge-2')
        row = next(s for s in d['steps'] if s['kind'] == 'findings')
        self.assertEqual(d['task_contexts'][row['presentation']['task_context_id']]['objective'], 'Review another saved sample')
        self.assertTrue(row['milestone'])
        self.assertIn('Not recorded', row['presentation']['missing_links'][0])
        self.assertFalse(d['solved_path']['verification_recorded'])
        self.assertIn('Path incomplete', d['solved_path']['status'])
        self.assertTrue(any(s['kind'] == 'missing' and s['id'] in d['solved_path']['step_ids'] for s in d['steps']))

    def test_machine_and_notes_use_same_read_only_presentation(self):
        self.write('machine_labs/sample-1/run-c/report.json', {'findings': [{'id': 'm', 'title': 'Saved machine observation', 'status': 'verified'}]})
        d = self.store.detail('machine-1')
        self.assertTrue(next(s for s in d['steps'] if s['kind']=='findings')['milestone'])
        self.assertTrue(all('presentation' in s for s in d['steps']))
        note = self.root / 'labs/fixture-one-1/SOLUTION.md'
        note.write_text('# Success\nThis undated note says success but has no structured verification.\n')
        a = next(a for a in self.store.detail('challenge-1')['attempts'] if a['label']=='Saved notes')
        d = self.store.detail('challenge-1', a['key'])
        self.assertFalse(d['solved_path']['verification_recorded'])
        self.assertTrue(all(s['story']['badge']=='Undated account' for s in d['steps'] if s['kind']=='notes'))

    def test_evidence_does_not_leak_from_another_attempt(self):
        self.add_context()
        self.write('runs/fixture-one-1/run-b/report.json', {'findings': [{'id': 'b', 'title': 'Later sample', 'status': 'verified', 'evidence_id': 'x', 'task_id': 'task-a'}]})
        a = next(a for a in self.store.detail('challenge-1')['attempts'] if a['label']=='run-b')
        d = self.store.detail('challenge-1', a['key'])
        row = next(s for s in d['steps'] if s['kind']=='findings')
        self.assertEqual(row['presentation']['objective'], 'Not recorded')
        self.assertEqual(row['presentation']['links'], [])
        self.assertEqual(len(row['presentation']['missing_links']), 2)

    def test_readable_capture_preserves_raw_source_and_redaction(self):
        d = self.store.detail('challenge-1')
        row = next(s for s in d['steps'] if s['kind']=='capture')
        self.assertTrue(row['title'].startswith('Captured a response'))
        self.assertIn('Status: 200', row['presentation']['observation'])
        self.assertIn('value redacted', row['presentation']['observation'])
        self.assertEqual(row['presentation']['significance'], 'Not recorded')
        source = self.store.evidence('challenge-1', d['attempt'], row['source']['id'])
        self.assertIn('headers', source['record']['request'])
        self.assertNotIn('sensitive', json.dumps(d))

    def test_saved_task_results_are_visible_stages_with_concise_context(self):
        self.add_context()
        d = self.store.detail('challenge-1')
        row = next(s for s in d['steps'] if s['kind']=='task_result')
        self.assertIn(row['id'], d['solved_path']['step_ids'])
        self.assertIn('Compare the saved sample', row['story']['action'])
        self.assertIn('sample was reviewed', row['story']['result'])
        self.assertIn('1 response', row['story']['result'])
        self.assertEqual(row['story']['next'], 'Not recorded')
        self.assertEqual(row['timestamp'], 180)
        self.assertNotIn('saved-digest', json.dumps(row['story']))
        self.assertNotIn('PRIVATE_TRACE', json.dumps(row['story']))
        self.assertNotIn('runs/', json.dumps(row['story']))

    def test_planned_work_is_not_reported_as_a_confirmed_finding(self):
        self.add_context()
        with closing(sqlite3.connect(self.run/'graph.db')) as db, db:
            db.execute('ALTER TABLE tasks ADD COLUMN role TEXT')
            db.execute('UPDATE tasks SET role=?, result=?, goal=?', ('orchestrator-planner', json.dumps({'accepted':[{'id':'planned'}], 'rejected':[], 'rationale':'The previous sample needed another review.'}), json.dumps({'objective':'Review the next sample','next_step':'Compare the next saved sample.'})))
        d=self.store.detail('challenge-1')
        row=next(s for s in d['steps'] if s['kind']=='task_result')
        self.assertEqual(row['story']['badge'], 'Planning')
        self.assertIn('Selected 1 follow-up task', row['story']['result'])
        self.assertTrue(row['story']['next'].startswith('Planned follow-up:'))
        with closing(sqlite3.connect(self.run/'graph.db')) as db, db:
            db.execute('UPDATE tasks SET result=?', (json.dumps({'accepted':[],'rejected':[]}),))
        d=self.store.detail('challenge-1')
        self.assertNotIn(next(s for s in d['steps'] if s['kind']=='task_result')['id'],d['solved_path']['step_ids'])

    def test_analysis_metrics_and_submission_messages_are_readable(self):
        self.add_context()
        with closing(sqlite3.connect(self.run/'graph.db')) as db, db:
            db.execute('ALTER TABLE tasks ADD COLUMN role TEXT')
            db.execute('UPDATE tasks SET role=?, result=?', ('js-analyst',json.dumps({'scripts_analyzed':4,'source_maps_analyzed':1,'endpoints_recorded':9,'errors':[]})))
        d=self.store.detail('challenge-1')
        story=next(s for s in d['steps'] if s['kind']=='task_result')['story']
        self.assertEqual(story['title'],'Reviewed client-side code')
        self.assertIn('4 scripts reviewed',story['result'].lower())
        self.assertIn('9 endpoints identified',story['result'])
        self.write('labs/fixture-one-1/last_attempt.json', {'run_dir':str(self.run),'flag_api_responses':[{'http_status':200,'message':'Submission received'}]})
        d=self.store.detail('challenge-1')
        response=next(s for s in d['steps'] if s['kind']=='verification')
        self.assertIn(response['id'],d['solved_path']['step_ids'])
        self.assertEqual(response['story']['result'],'Submission received.')
        self.assertFalse(d['solved_path']['verification_recorded'])

    def test_logs_fill_task_activity_and_orphan_captures_remain_visible(self):
        with closing(sqlite3.connect(self.run/'graph.db')) as db, db:
            db.execute('INSERT INTO events VALUES (?, ?, ?, ?, ?)', ('call','tool_call',json.dumps({'name':'http_probe','input':{}}),'task-a',120))
            db.execute('UPDATE exchanges SET response=?', (json.dumps({'status':200,'body_size':640,'body_preview':'<html><title>Sample page</title></html>'}),))
        d=self.store.detail('challenge-1')
        capture=next(s for s in d['steps'] if s['kind']=='capture')
        self.assertIn(capture['id'],d['solved_path']['step_ids'])
        self.assertIn('Sample page',capture['story']['result'])
        self.assertIn('640 bytes',capture['story']['result'])
        self.add_context()
        d=self.store.detail('challenge-1')
        task=next(s for s in d['steps'] if s['kind']=='task_result')
        self.assertIn('1 HTTP probe',task['story']['action'])
        capture=next(s for s in d['steps'] if s['kind']=='capture')
        self.assertIn(capture['id'],d['solved_path']['step_ids'])
        self.assertEqual(capture['story']['badge'], 'First response')

    def test_saved_completion_counts_do_not_invent_verification_or_difficulty(self):
        self.write('labs/second-2/last_attempt.json', {'solved': False, 'difficulty': 'Very Easy'})
        self.write('machine_labs/sample-1/LATEST_BATCH_RESULT.json', {'user_owned': True, 'root_owned': False})
        entries = {item['key']: item for item in self.store.catalog()['items']}
        self.assertTrue(entries['challenge-1']['saved_solved'])
        self.assertFalse(entries['challenge-2']['saved_solved'])
        self.assertFalse(entries['machine-1']['saved_solved'])
        self.assertEqual(entries['challenge-2']['difficulty'], 'Very Easy')
        self.assertEqual(entries['machine-1']['difficulty'], 'Not recorded')

    def test_story_text_drops_code_and_reference_navigation(self):
        from rek_agent.methodology import brief
        value='Reviewed the saved sample.\n```sh\nrun-this-command\n```\nEvidence ID: 123\nSaved /Users/example/private/log.json'
        result=brief(value)
        self.assertIn('Reviewed the saved sample',result)
        for absent in ('run-this-command','123','/Users/'):
            self.assertNotIn(absent,result)

    def test_story_summary_keeps_a_long_sentence_complete(self):
        from rek_agent.methodology import brief
        sentence = 'Reviewed the saved sample alongside ' + 'the earlier recorded observation, ' * 12 + 'and recorded the final comparison.'
        self.assertEqual(brief(sentence, 180), sentence)
        self.assertEqual(brief(sentence + ' Another saved sentence.', 180), sentence)

    def test_planner_details_use_complete_saved_decisions_for_each_lab(self):
        from rek_agent.methodology import task_story
        objective = 'Compare the saved observations from ' + 'the previous review and ' * 12 + 'the final review.'
        reason = 'The saved summary reported a difference. The earlier review did not explain it.'
        for name in ('Fixture One', 'Fixture Two', 'Fixture Machine'):
            with self.subTest(lab=name):
                story = task_story({'role':'orchestrator-planner', 'goal':{'objective':name}, 'result':{
                    'rationale':'Decisions: Compare the saved ob…',
                    'accepted':[{'objective':objective, 'rationale':reason}, {'objective':'Review the next saved sample.'}],
                    'rejected':[{'objective':'Duplicate review'}],
                }}, [])
                self.assertEqual(story['action'], objective + '\nReason: ' + reason + '\n\nReview the next saved sample.\nReason: Not recorded')
                self.assertEqual(story['result'], 'Selected 2 follow-up tasks and set aside 1 proposal.')
                self.assertEqual(story['next'], 'Not recorded')
                self.assertEqual(story['badge'], 'Planning')

    def test_methodology_is_part_of_console_page_and_assets(self):
        with patch.dict(web._DEFAULTS, {'token': 'fixture-page-token'}):
            client = web.app.test_client()
            base = 'http://127.0.0.1:5050'
            headers = {'X-REK-Token': 'fixture-page-token'}
            page = client.get('/', base_url=base, headers=headers).get_data(as_text=True)
            self.assertIn('id="rek-methodology"', page)
            self.assertIn('What happened', page)
            self.assertIn('What it found', page)
            self.assertIn('What followed', page)
            self.assertNotIn('id="rkl-evidence"', page)
            self.assertNotIn('id="rkl-record"', page)
            self.assertIn('Solved path', page)
            self.assertIn('id="rkl-clear-search"', page)
            self.assertIn('id="rkl-search-status"', page)
            self.assertNotIn('/static/methodology.html', page)
            for asset in ('methodology.js', 'methodology.css'):
                response = client.get('/static/' + asset, base_url=base, headers=headers)
                self.assertEqual(response.status_code, 200)
            script = client.get('/static/methodology.js', base_url=base, headers=headers).get_data(as_text=True)
            self.assertNotIn('/static/methodology.html', script)
            self.assertIn('/api/methodology', script)

    def test_workspace_setting_accepts_workspace_or_challenges_directory(self):
        nested = self.root / 'challenges'
        nested.mkdir()
        with patch.dict(os.environ, {'REK_METHODOLOGY_WORKSPACE': str(self.root)}):
            self.assertEqual(workspace_root(), nested)
        with patch.dict(os.environ, {'REK_METHODOLOGY_WORKSPACE': str(nested)}):
            self.assertEqual(workspace_root(), nested)

    def test_missing_workspace_has_explicit_empty_catalog(self):
        result = MethodologyStore(self.root / 'missing').catalog()
        self.assertFalse(result['workspace_available'])
        self.assertEqual(result['total'], 0)
        self.assertEqual(result['items'], [])

    def test_authenticated_routes_are_read_only(self):
        defaults = dict(web._DEFAULTS)
        self.addCleanup(lambda: (web._DEFAULTS.clear(), web._DEFAULTS.update(defaults)))
        web._DEFAULTS['token'] = 'methodology-test-token'
        client = web.app.test_client()
        base = 'http://127.0.0.1:5050'
        headers = {'X-REK-Token': web._DEFAULTS['token']}
        with patch.dict(os.environ, {'REK_METHODOLOGY_WORKSPACE': str(self.root)}):
            self.assertEqual(client.get('/api/methodology', base_url=base).status_code, 403)
            response = client.get('/api/methodology', base_url=base, headers=headers)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.headers['Cache-Control'], 'no-store')
            response = client.get('/api/methodology/challenge-1', base_url=base, headers=headers)
            data = response.get_json()
            self.assertNotIn('evidence', data)
            step = next(s for s in data['steps'] if s['source'])
            url = '/api/methodology/challenge-1/evidence/' + step['source']['id'] + '?attempt=' + data['attempt']
            self.assertEqual(client.get(url, base_url=base, headers=headers).status_code, 200)
            self.assertEqual(client.get('/api/methodology/unknown', base_url=base, headers=headers).status_code, 404)
            self.assertEqual(client.post('/api/methodology', base_url=base, headers=headers).status_code, 405)


if __name__ == '__main__':
    unittest.main()
