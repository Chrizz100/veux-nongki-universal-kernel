#!/usr/bin/env python3
"""Regression gates for mandatory driver fixes across update and replay paths."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock
import veux_device_fixes as f
import veux_config_compat as compat
import veux_release_device as d
import veux_rpm_fixes as rpm
import veux_rpm24 as rpm24
import veux_wakeup_fixes as wakeup
import veux_khush as khush
import veux_netfeat as netfeat
import veux_release as r
import veux_update_engine as e
import test_veux_release as release_tests


class DeviceTests(unittest.TestCase):
    def fixture(self, root):
        repo = root / 'repo'
        folder = repo / f.PATCHSETS['5.4.274']
        folder.mkdir(parents=True)
        e.write_json(repo / 'common/update/source-recipes.json', e.config())
        src = root / 'source'
        work = root / 'work'
        work.mkdir()
        rows = []
        for i, name in enumerate(('bq2589x_charger.c', 'wt_chg.c')):
            rel = 'drivers/power/supply/qcom/' + name
            p = src / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text('original\n')
            patch = folder / (str(i) + '.patch')
            patch.write_text(f'--- a/{rel}\n+++ b/{rel}\n@@ -1 +1 @@\n-original\n+fixed\n')
            test = folder / (str(i) + '.py')
            test.write_text('import pathlib, sys\nassert pathlib.Path(sys.argv[1]).read_text() == "fixed\\n"\n')
            rows.append(dict(source=rel, patch=patch.name, test=test.name,
                before_sha256=e.digest(p), after_sha256=hashlib.sha256(b'fixed\n').hexdigest(),
                patch_sha256=e.digest(patch), test_sha256=e.digest(test)))
        (src / 'drivers/power/supply/qcom/bq2589x_reg.h').write_text('header\n')
        e.write_json(folder / 'manifest.json', dict(schema=1, id='fixture', kernel='5.4.274',
            recipe_blob=e.config()['lineages']['5.4.274']['blob'], reference_run='fixture', files=rows))
        return repo, src, work, folder, rows

    @mock.patch.dict(f.PATCHSETS, {'5.4.274': 'common/device-fixes/5.4.274/charger-diag08'})
    def test_real_manifest_preserves_exact_diag08_hashes_and_all_host_tests(self):
        proof = f.expected('5.4.274')[0]
        self.assertEqual(proof['id'], 'charger-diag08')
        self.assertEqual(proof['reference_run'], '36698563062')
        self.assertEqual(proof['source_sha256']['drivers/power/supply/qcom/bq2589x_charger.c'],
                         '0aa9b1516a8a5fa2efe30b4cc9be56c03d030f7282e1b7ef8066615c9172c241')
        self.assertEqual(proof['source_sha256']['drivers/power/supply/qcom/wt_chg.c'],
                         'c8c785d03e2c723c9a23b89f7728e16ee3bb07e888e8cfc221ce406b6f73d1ef')
        self.assertEqual(proof['source_sha256']['drivers/power/supply/qcom/sc8551_charger.c'],
                         '035d1204b1a4796546c90ab1f448f9ba00889164c731719e3096e4fcafc5cd69')
        _, data, _ = f.load('5.4.274')
        diag05 = json.loads((e.REPO / 'common/device-fixes/5.4.274/charger-diag05/manifest.json').read_text())
        self.assertEqual(data['files'][0], diag05['files'][0])
        self.assertEqual(data['files'][1]['before_sha256'], diag05['files'][1]['before_sha256'])
        tests = {t['test']: t for row in data['files'] for t in f.host_tests(row)}
        self.assertEqual(set(tests), {'test_bq2589x.py', 'test_usb_voltage.py', 'test_i2c_callers.py', 'test_usb_type.py', 'test_battery_voltage.py', 'test_sc8551_adc.py'})
        diag07 = json.loads((e.REPO / 'common/device-fixes/5.4.274/charger-diag07/manifest.json').read_text())
        self.assertEqual(data['files'][:2], diag07['files'])
        self.assertEqual(len(data['files']), 3)
        self.assertEqual(data['device_validation'], 'not-performed')
        self.assertEqual(tests['test_sc8551_adc.py']['test_sha256'],
                         '41e9baeadf41abf6a6ecf012db79e5b6f4f4739da0cb8f34c1c031bdbc71e1b7')
        self.assertEqual({a['file'] for a in tests['test_sc8551_adc.py']['assets']},
                         {'candidate.json', 'sc8551_reg.h', 'qti_power_supply_iio.h'})
        diag06 = json.loads((e.REPO / 'common/device-fixes/5.4.274/charger-diag06/manifest.json').read_text())
        self.assertEqual(data['files'][0], diag06['files'][0])
        self.assertEqual(data['files'][1]['extra_tests'][0], diag06['files'][1]['extra_tests'][0])
        self.assertEqual(data['files'][1]['test_sha256'], diag06['files'][1]['test_sha256'])
        self.assertEqual(tests['test_battery_voltage.py']['test_sha256'],
                         'd5ea2f9075bba88c28b68b8bc268a605d508056ba84e2f87ce9af5e5efff10b0')
        self.assertEqual(tests['test_usb_type.py']['test_sha256'],
                         '21de1bf28aaa03b79106a0f9517aded52b336b3d2b5f65ec2b4f6a48190e3459')
        self.assertEqual(tests['test_usb_type.py']['assets'], [{
            'file': 'usb_type_reference.h',
            'sha256': 'fe8b62b44b61bdeb0e618d3a53346a0c9bb77d36e30d08dc8c9dc22cf9f92146'}])
        self.assertEqual(tests['test_i2c_callers.py']['test_sha256'],
                         '400ac52e581c9f87ce33c474cccc2b38ad61b1c1a98e3e0dc7254c73140867d9')
        self.assertEqual(tests['test_i2c_callers.py']['assets'], [{
            'file': '0003-bq2589x-check-init-and-adapter-errors.patch',
            'sha256': '3575dc10c0d96ead626fdd1e555db16f402dadbff189f926569dd7e90cd705b2'}])

    @mock.patch.dict(f.PATCHSETS, {'5.4.274': 'common/device-fixes/5.4.274/charger-temp-r1'})
    def test_temperature_fix_retains_diag08_behavioral_gates(self):
        folder, data, proof = f.load('5.4.274')
        old_folder = e.REPO / 'common/device-fixes/5.4.274/charger-diag08'
        old = json.loads((old_folder / 'manifest.json').read_text())
        self.assertEqual(data['id'], 'charger-temp-r1')
        self.assertEqual(data['baseline_patchset'], 'charger-diag08')
        self.assertEqual(data['device_validation'], 'not-performed')
        self.assertEqual(data['files'][0], old['files'][0])
        self.assertEqual(data['files'][2], old['files'][2])
        current, previous = data['files'][1], old['files'][1]
        for key in ('source', 'before_sha256', 'test', 'test_sha256'):
            self.assertEqual(current[key], previous[key])
        self.assertEqual(current['after_sha256'],
                         '107cbc7bc8c1816f9821bcef8a201ef2977c948e5acd171ec2b7a4c4c1650ce4')
        self.assertEqual(current['extra_tests'][0], previous['extra_tests'][0])
        self.assertEqual(current['extra_tests'][-1]['test'], 'test_cp_temperature.py')
        # Only the whole-file scope pin of the old voltage test is advanced;
        # its compiler harness and all existing behavioral assertions survive.
        old_test = (old_folder / 'test_battery_voltage.py').read_text()
        new_test = (folder / 'test_battery_voltage.py').read_text()
        self.assertEqual(new_test.split('\n', 10)[10], old_test.replace('remaining driver byte-identical to Diag06', 'remaining driver matches charger-temp-r1 scope').split('\n', 10)[10])
        for row in data['files']:
            for test in f.host_tests(row):
                if test['test'] not in ('test_battery_voltage.py', 'test_cp_temperature.py'):
                    self.assertEqual((folder / test['test']).read_bytes(),
                                     (old_folder / test['test']).read_bytes())
        self.assertEqual(proof['source_sha256'][current['source']], current['after_sha256'])

    def test_pm_fix_keeps_cumulative_drivers_and_temperature_assertions(self):
        folder, data, proof = f.load('5.4.274')
        old_folder = e.REPO / 'common/device-fixes/5.4.274/charger-temp-r1'
        old = json.loads((old_folder / 'manifest.json').read_text())
        self.assertEqual(data['id'], 'charger-pm-r1')
        self.assertEqual(data['baseline_patchset'], 'charger-temp-r1')
        self.assertEqual(data['device_validation'], 'not-performed')
        self.assertEqual(data['reference_run'], 'not-built')
        self.assertEqual(data['files'][0], old['files'][0])
        self.assertEqual(data['files'][2], old['files'][2])
        row = data['files'][1]
        self.assertEqual(row['after_sha256'],
                         'c2827c16f8d09b9d35fb12018e4415f1d11338863efefdd10ca070418e4082aa')
        self.assertEqual(row['extra_tests'][-1]['test'], 'test_wt_pm.py')
        for entry in data['files']:
            for test in f.host_tests(entry):
                name = test['test']
                if name == 'test_wt_pm.py':
                    continue
                text = (folder / name).read_text()
                if name in ('test_battery_voltage.py', 'test_cp_temperature.py'):
                    self.assertEqual(test['assets'], [{'file': 'test_wt_pm.py',
                        'sha256': e.digest(folder / 'test_wt_pm.py')}])
                    text = text.replace('from test_wt_pm import reviewed_baseline\n', '')
                    text = text.replace('source = reviewed_baseline(args.source.read_text())',
                                        'source = args.source.read_text()')
                    text = text.replace('    if not args.expect_old_defects:\n'
                                        '        source=reviewed_baseline(source)\n', '')
                self.assertEqual(text, (old_folder / name).read_text())
        self.assertEqual(proof['source_sha256'][row['source']], row['after_sha256'])

    def test_extra_tests_and_assets_are_required_before_driver_mutation(self):
        for mode in ('success', 'test_drift', 'asset_drift', 'host_failure',
                     'missing_asset', 'asset_path', 'asset_symlink'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                repo, src, work, folder, rows = self.fixture(Path(tmp))
                asset = folder / 'reference.patch'
                asset.write_text('reference\n')
                test = folder / 'extra.py'
                test.write_text('from pathlib import Path\nimport sys\n'
                    'assert Path(sys.argv[1]).read_text() == "fixed\\n"\n'
                    'assert Path(__file__).with_name("reference.patch").read_text() == "reference\\n"\n'
                    'print("EXTRA_TEST=PASS")\n')
                extra = dict(test=test.name, test_sha256=e.digest(test),
                    assets=[dict(file=asset.name, sha256=e.digest(asset))])
                if mode == 'test_drift':
                    test.write_text('print("tampered")\n')
                elif mode == 'asset_drift':
                    asset.write_text('tampered\n')
                elif mode == 'host_failure':
                    test.write_text('raise SystemExit(1)\n')
                    extra['test_sha256'] = e.digest(test)
                elif mode == 'missing_asset':
                    asset.unlink()
                elif mode == 'asset_path':
                    extra['assets'][0]['file'] = '../reference.patch'
                elif mode == 'asset_symlink':
                    asset.rename(asset.with_suffix('.backup'))
                    asset.symlink_to(asset.with_suffix('.backup').name)
                manifest = json.loads((folder / 'manifest.json').read_text())
                manifest['files'][1]['extra_tests'] = [extra]
                e.write_json(folder / 'manifest.json', manifest)
                before = [e.digest(src / row['source']) for row in rows]
                with mock.patch.object(e, 'REPO', repo):
                    if mode == 'success':
                        proof = f.apply(src, '5.4.274', work)
                        f.verify_source(src, '5.4.274', proof)
                        self.assertIn('EXTRA_TEST=PASS', (work / 'extra.py.log').read_text())
                    else:
                        with self.assertRaises((e.Blocked, subprocess.SubprocessError)):
                            f.apply(src, '5.4.274', work)
                        self.assertEqual([e.digest(src / row['source']) for row in rows], before)
                        self.assertFalse((work / 'DEVICE-FIXES.json').exists())

    def test_apply_and_repeat_accept_only_exact_postimages(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, src, work, _, rows = self.fixture(Path(tmp))
            with mock.patch.object(e, 'REPO', repo):
                proof = f.apply(src, '5.4.274', work)
                self.assertEqual(f.apply(src, '5.4.274', work), proof)
                f.verify_source(src, '5.4.274', proof)
                (src / rows[0]['source']).write_text('changed after compile\n')
                with self.assertRaisesRegex(e.Blocked, 'changed during build'):
                    f.verify_source(src, '5.4.274', proof)

    def test_source_payload_and_test_failures_leave_both_drivers_untouched(self):
        for mode in ('second_source', 'patch', 'test', 'postimage', 'host_failure', 'symlink'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                repo, src, work, folder, rows = self.fixture(Path(tmp))
                if mode == 'second_source':
                    (src / rows[1]['source']).write_text('unexpected\n')
                elif mode in ('patch', 'test'):
                    (folder / rows[1][mode]).write_text('tampered\n')
                elif mode == 'symlink':
                    p = src / rows[1]['source']
                    p.rename(p.with_suffix('.backup'))
                    p.symlink_to(p.with_suffix('.backup').name)
                else:
                    manifest = json.loads((folder / 'manifest.json').read_text())
                    if mode == 'postimage':
                        manifest['files'][1]['after_sha256'] = '0' * 64
                    else:
                        test = folder / rows[1]['test']
                        test.write_text('raise SystemExit(1)\n')
                        manifest['files'][1]['test_sha256'] = e.digest(test)
                    e.write_json(folder / 'manifest.json', manifest)
                before = [e.digest(src / row['source']) for row in rows]
                with mock.patch.object(e, 'REPO', repo), self.assertRaises((e.Blocked, subprocess.SubprocessError)):
                    f.apply(src, '5.4.274', work)
                self.assertEqual([e.digest(src / row['source']) for row in rows], before)

    def test_other_lineages_do_not_receive_274_driver_patches(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            for label in e.config()['lineages']:
                if label != '5.4.274':
                    self.assertEqual(f.apply(p, label, p), [])
            self.assertEqual(list(p.iterdir()), [])

    def test_both_integration_paths_require_fixes_before_compile(self):
        for replay in (True, False):
            for fail_fix in ('charger', 'rpm', 'wakeup', None):
                with self.subTest(replay=replay, fail_fix=fail_fix), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    bundle = root / 'bundle'
                    bundle.mkdir()
                    targets = release_tests.ReleaseTests().targets()
                    targets.update(repository_sha=e.git(e.REPO, 'rev-parse', 'HEAD'),
                        golden_sha256=e.digest(e.REPO / e.config()['golden_contract']), lineages=['5.4.274'])
                    e.write_json(bundle / 'targets.json', targets)
                    args = argparse.Namespace(kernel='5.4.274', bundle=bundle, work=root/'builds/5.4.274',
                        public=root/'public/5.4.274', overlays=root/'overlays', jobs=1)
                    events = []
                    def materialize(label, work):
                        src = work / 'source'
                        release_tests.ReleaseTests().source(src)
                        return {'source': str(src)}
                    def apply(*unused):
                        events.append('fixes')
                        if fail_fix == 'charger':
                            raise e.Blocked('injected driver drift')
                        return f.expected('5.4.274')
                    def apply_rpm(*unused):
                        events.append('rpm')
                        if fail_fix == 'rpm':
                            raise e.Blocked('injected RPM drift')
                        return rpm.expected('5.4.274')
                    def apply_rpm24(*unused):
                        events.append('rpm24')
                        return [{'id': rpm24.ID, 'kernel': rpm24.KERNEL, 'source': rpm24.SOURCE, 'max_buffered': 24, 'host_tested': True, 'device': False, 'source_sha256': '1' * 64, 'post_rpm_sleep_sha256': rpm24.PREVIOUS_SHA256}]
                    def apply_wakeup(*unused):
                        events.append('wakeup')
                        if fail_fix == 'wakeup':
                            raise e.Blocked('injected wakeup drift')
                        return wakeup.expected('5.4.274')
                    def apply_khush(*unused):
                        events.append('khush')
                        return khush.expected('5.4.274')
                    def apply_netfeat(*unused):
                        events.append('netfeat')
                        return netfeat.expected('5.4.274')
                    def compile(label, state, targets, work, jobs):
                        self.assertEqual(events, ['fixes', 'verified', 'rpm', 'rpm_verified', 'rpm24', 'rpm24_verified', 'wakeup', 'wakeup_verified', 'khush', 'khush_verified', 'netfeat', 'netfeat_verified'])
                        events.append('compile')
                        image = work / 'Image'
                        image.write_bytes(b'kernel')
                        return image, dict(kernel=label, compile=True, image_sha256=e.digest(image),
                                           config_compat=compat.expected_proof())
                    def package(image, targets, result, work, public):
                        (public / 'kernel.zip').write_bytes(b'package')
                        result.update(package=True, package_file='kernel.zip')
                        e.write_json(public / 'PACKAGE-STATUS.json', result)
                    def boot(image, result, work):
                        p = work / 'static/boot.img'
                        p.parent.mkdir()
                        p.write_bytes(b'boot')
                        result.update(static_boot=True, static_boot_sha256=e.digest(p))
                    with ExitStack() as stack:
                        for obj, name, kwargs in [
                            (e, 'materialize', dict(side_effect=materialize)),
                            (e, 'prepare_dtb_reference', dict(return_value={})),
                            (r, 'replay_current', dict(return_value=replay)),
                            (e, 'apply_update', {}),
                            (f, 'apply', dict(side_effect=apply)),
                            (f, 'verify_source', dict(side_effect=lambda *a: events.append('verified'))),
                            (rpm, 'apply', dict(side_effect=apply_rpm)),
                            (rpm, 'verify_source', dict(side_effect=lambda *a: events.append('rpm_verified'))),
                            (rpm24, 'apply', dict(side_effect=apply_rpm24)),
                            (rpm24, 'verify_source', dict(side_effect=lambda *a: events.append('rpm24_verified'))),
                            (rpm24, 'verify_composed_source', dict(side_effect=lambda *a: events.append('rpm24_composed_verified'))),
                            (wakeup, 'apply', dict(side_effect=apply_wakeup)),
                            (wakeup, 'verify_source', dict(side_effect=lambda *a: events.append('wakeup_verified'))),
                            (khush, 'apply', dict(side_effect=apply_khush)),
                            (khush, 'verify_source', dict(side_effect=lambda *a: events.append('khush_verified'))),
                            (netfeat, 'apply', dict(side_effect=apply_netfeat)),
                            (netfeat, 'verify_source', dict(side_effect=lambda *a: events.append('netfeat_verified'))),
                            (netfeat, 'verify_build', dict(return_value=list(netfeat.REQUIRED))),
                            (wakeup, 'verify_build', dict(return_value=['wakeup_reason_init', 'last_resume_reason_show', 'last_suspend_time_show'])),
                            (compat, 'compile_kernel', dict(side_effect=compile)),
                            (e, 'package_kernel', dict(side_effect=package)),
                            (e, 'static_boot', dict(side_effect=boot))]:
                            stack.enter_context(mock.patch.object(obj, name, **kwargs))
                        if fail_fix:
                            with self.assertRaises(e.Blocked):
                                d.worker(args)
                            compat.compile_kernel.assert_not_called()
                            self.assertFalse((args.public / 'RESULT.json').exists())
                        else:
                            d.worker(args)
                            self.assertEqual(events, ['fixes', 'verified', 'rpm', 'rpm_verified', 'rpm24', 'rpm24_verified',
                                                      'wakeup', 'wakeup_verified', 'khush', 'khush_verified', 'netfeat', 'netfeat_verified', 'compile', 'verified', 'rpm24_composed_verified', 'wakeup_verified', 'khush_verified'])
                            row = json.loads((args.public / 'RESULT.json').read_text())
                            self.assertEqual(row['device_fixes'], f.expected('5.4.274'))
                            self.assertEqual(row['rpm_fixes'], rpm.expected('5.4.274'))
                            self.assertEqual(row['rpm24_fixes'], apply_rpm24())
                            events.pop()  # remove only test fixture generator marker
                            self.assertEqual(row['wakeup_fixes'], wakeup.expected('5.4.274'))
                            wakeup.verify_build.assert_called_once_with('5.4.274', args.work)
                            self.assertEqual(row['config_compat'], compat.expected_proof())
                            self.assertFalse(row['device'])
                            self.assertEqual({p.name for p in args.public.iterdir()},
                                {'kernel.zip', row['boot_file'], 'RESULT.json', 'SHA256SUMS.txt'})
                        self.assertEqual(e.apply_update.call_count, 0 if replay else 1)
                    self.assertFalse(args.work.exists())

    def test_promotion_rejects_missing_or_old_fix_proof_before_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            e.write_json(root / 'bundle/targets.json', {'lineages': ['5.4.274']})
            args = argparse.Namespace(bundle=root/'bundle', artifacts=root/'artifacts')
            old_proofs = []
            for old_id in ('charger-diag04', 'charger-diag05', 'charger-diag06', 'charger-diag07', 'charger-diag08', 'charger-temp-r1'):
                old_manifest = e.REPO / f'common/device-fixes/5.4.274/{old_id}/manifest.json'
                old_data = json.loads(old_manifest.read_text())
                old_proofs.append([dict(id=old_data['id'], manifest_sha256=e.digest(old_manifest),
                    reference_run=old_data['reference_run'], host_tests=True,
                    source_sha256={row['source']: row['after_sha256'] for row in old_data['files']})])
            for proof in (None, [], *old_proofs, f.expected('5.4.274')):
                e.write_json(args.artifacts / '5.4.274/RESULT.json',
                             {'device_fixes': proof,
                              'rpm_fixes': rpm.expected('5.4.274'),
                              'wakeup_fixes': wakeup.expected('5.4.274'),
                              'khush_fixes': khush.expected('5.4.274'),
                              'wakeup_linked_symbols': ['wakeup_reason_init', 'last_resume_reason_show', 'last_suspend_time_show'],
                              'config_compat': compat.expected_proof(),
                              'config_audit': compat.reference_report()})
                with mock.patch.object(r, 'promote') as promote:
                    if proof == f.expected('5.4.274'):
                        d.promote(args)
                        promote.assert_called_once_with(args)
                    else:
                        with self.assertRaises(e.Blocked):
                            d.promote(args)
                        promote.assert_not_called()

    def test_v4_uses_required_worker_and_promotion_and_preserves_legacy_scripts(self):
        workflow = e.yaml_read(e.REPO / '.github/workflows/veux-all-in-one-updater-v4.yml')
        steps = workflow['jobs']['update']['steps']
        run = '\n'.join(s.get('run', '') for s in steps)
        # The required device worker is reached through the auto-follow wrapper, which only
        # adds BakaSU host hooks around it and then delegates to veux_release_device.main().
        self.assertEqual(run.count('veux_auto_follow.py worker'), len(e.config()['lineages']))
        self.assertNotIn('veux_release_device.py worker', run)
        wrapper = (e.REPO / 'common/scripts/veux_auto_follow.py').read_text()
        self.assertIn('import veux_release_device as device', wrapper)
        self.assertIn('return device.main()', wrapper)
        # Promotion stages the BakaSU snapshot with the same engine function and so goes through the wrapper too.
        self.assertEqual(run.count('veux_auto_follow.py promote'), 1)
        self.assertNotIn('veux_release_device.py promote', run)
        self.assertNotIn('veux_release.py worker', run)
        self.assertIn('test_veux_device_fixes.py', run)

    def test_real_promotion_retains_device_proof_in_current_build(self):
        expected = {label: f.expected(label) for label in e.config()['lineages']}
        rpm_expected = {label: rpm.expected(label) for label in e.config()['lineages']}
        wakeup_expected = {label: wakeup.expected(label) for label in e.config()['lineages']}
        with tempfile.TemporaryDirectory() as tmp:
            repo, targets, args = release_tests.ReleaseTests().fixture(Path(tmp))
            for label in targets['lineages']:
                path = args.artifacts / label / 'RESULT.json'
                row = json.loads(path.read_text())
                row['device_fixes'] = expected[label]
                row['rpm_fixes'] = rpm_expected[label]
                row['wakeup_fixes'] = wakeup_expected[label]
                row['khush_fixes'] = khush.expected(label)
                row['wakeup_linked_symbols'] = ['wakeup_reason_init', 'last_resume_reason_show', 'last_suspend_time_show'] if label == '5.4.274' else []
                if label == '5.4.274':
                    row['config_compat'] = compat.expected_proof()
                    row['config_audit'] = compat.reference_report()
                e.write_json(path, row)
            with mock.patch.object(e, 'REPO', repo), \
                 mock.patch.object(e, 'check_repo', return_value=({'golden_contract': 'golden'}, {})), \
                 mock.patch.object(e, 'config', return_value={'golden_contract': 'golden'}), \
                 mock.patch.object(e, 'normalized_resukisu', side_effect=lambda donor, entry, dest: shutil.copytree(donor/'kernel', dest)), \
                 mock.patch.object(f, 'expected', side_effect=lambda label: expected[label]), \
                 mock.patch.object(rpm, 'expected', side_effect=lambda label: rpm_expected[label]), \
                 mock.patch.object(wakeup, 'expected', side_effect=lambda label: wakeup_expected[label]):
                d.promote(args)
            current = json.loads((repo / r.CURRENT).read_text())
            self.assertEqual(current['lineages']['5.4.274']['device_fixes'], expected['5.4.274'])
            for label in targets['lineages']:
                self.assertEqual(current['lineages'][label]['rpm_fixes'], rpm_expected[label])
                self.assertEqual(current['lineages'][label]['wakeup_fixes'], wakeup_expected[label])
            self.assertEqual(current['lineages']['5.4.274']['config_compat'], compat.expected_proof())
            self.assertFalse(current['device_pass_inferred'])


class SemanticLiveIdentityTests(unittest.TestCase):
    """Target-based identity regression tests; no kernel compilation is performed."""

    @staticmethod
    def target(seed=b"semantic-live-fixture"):
        return {"tag": "v-test.1", "commit": hashlib.sha1(seed).hexdigest()}

    def test_identity_uses_each_target_not_a_historical_version(self):
        for seed, tag in ((b"a", "v-test.1"), (b"b", "v-next.8-rc2"),
                          (b"c", "custom_edition")):
            entry = self.target(seed)
            entry["tag"] = tag
            with self.subTest(tag=tag):
                self.assertEqual(e.resukisu_image_identity(entry),
                                 (tag + "-" + entry["commit"][:8]).encode())

    def test_invalid_target_metadata_is_rejected(self):
        good = self.target()
        cases = [None, {}, [], dict(good, tag=None), dict(good, tag=""),
                 dict(good, tag="bad\nname"), dict(good, tag="../escape"),
                 dict(good, tag="tag$(command)"), dict(good, tag="x" * 129),
                 dict(good, commit=None), dict(good, commit="short"),
                 dict(good, commit="g" * 40), dict(good, commit="0" * 39),
                 dict(good, commit="0" * 41)]
        for entry in cases:
            with self.subTest(entry=entry), self.assertRaises(e.Blocked):
                e.resukisu_image_identity(entry)

    def compile_probe(self, payload, entry=None, missing_object=None,
                      compiler_error=False, dtb_error=False):
        """Exercise the real compile_kernel validator with simulated compiler output."""
        entry = self.target() if entry is None else entry
        label = "5.4.274"
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            source = work / "source"
            original_out = source / "original-out"
            original_out.mkdir(parents=True)
            (original_out / ".config").write_text("CONFIG_KSU=y\n")
            output = work / "build"
            policy = {"lineages": {label: {"warning_limit": 0,
                      "dtb": {"path": "arch/arm64/boot/dts/fixture.dtb"}}}}
            state = {"source": str(source), "variables": ["O=original-out"],
                     "env": {"PATH": os.environ.get("PATH", "")},
                     "dtb_reference": {"fixture": True}}
            targets = {"components": {"resukisu": entry}}
            objects = ("fs/nomount/nomount.o", "fs/susfs.o",
                       "drivers/kernelsu/core/init.o", "drivers/kernelsu/built-in.a")

            def fake_command(argv, **kwargs):
                args = [str(value) for value in argv]
                log = kwargs.get("log")
                if log is not None:
                    Path(log).write_text("")
                if args[-1] == "kernelversion":
                    return label
                if args[-1] == "kernelrelease":
                    return label + "-semantic-test"
                if "Image" in args and "dtbs" in args:
                    image = output / "arch/arm64/boot/Image"
                    image.parent.mkdir(parents=True, exist_ok=True)
                    image.write_bytes(payload + b"\0" * (1024 * 1024 + 1))
                    dtb = output / policy["lineages"][label]["dtb"]["path"]
                    dtb.parent.mkdir(parents=True, exist_ok=True)
                    dtb.write_bytes(b"simulated-dtb")
                    for name in objects:
                        if name != missing_object:
                            p = output / name
                            p.parent.mkdir(parents=True, exist_ok=True)
                            p.write_bytes(b"simulated-object")
                    if compiler_error:
                        Path(log).write_text("error: simulated compiler failure\n")
                return ""

            with mock.patch.object(e, "config", return_value=policy), \
                 mock.patch.object(e, "run", side_effect=fake_command), \
                 mock.patch.object(e, "validate_build_config"), \
                 mock.patch.object(e, "verify_dtb",
                                   side_effect=e.Blocked("simulated DTB mismatch")
                                   if dtb_error else None):
                try:
                    _, result = e.compile_kernel(label, state, targets, work, 1)
                except e.Blocked:
                    self.assertFalse((work / "build-result.json").exists())
                    raise
            self.assertFalse(result["device"])
            return result

    def test_image_accepts_both_names_and_no_name(self):
        marker = e.resukisu_image_identity(self.target())
        for suffix in (b"@ReSukiSU", b"@BakaSU", b"@FutureSU", b""):
            with self.subTest(suffix=suffix):
                result = self.compile_probe(marker + suffix + b"\0susfs:\0NoMount:\0")
                self.assertTrue(result["compile"])  # simulated compiler output only

    def test_image_rejects_wrong_tag_commit_and_separate_legacy_markers(self):
        target = self.target()
        good = e.resukisu_image_identity(target)
        wrong = e.resukisu_image_identity(self.target(b"different-target"))
        for payload in (wrong, b"wrong-tag-" + target["commit"][:8].encode(),
                        b"@BakaSU\0" + target["commit"][:8].encode(),
                        good.replace(b"v-test.1", b"v-wrong.2")):
            with self.subTest(payload=payload), self.assertRaises(e.Blocked):
                self.compile_probe(payload + b"\0susfs:\0NoMount:\0")

    def test_susfs_nomount_and_compiled_objects_remain_required(self):
        marker = e.resukisu_image_identity(self.target())
        for payload in (marker + b"\0susfs:\0", marker + b"\0NoMount:\0"):
            with self.subTest(payload=payload), self.assertRaises(e.Blocked):
                self.compile_probe(payload)
        for name in ("fs/nomount/nomount.o", "fs/susfs.o",
                     "drivers/kernelsu/core/init.o", "drivers/kernelsu/built-in.a"):
            with self.subTest(object=name), self.assertRaises(e.Blocked):
                self.compile_probe(marker + b"\0susfs:\0NoMount:\0", missing_object=name)

    def test_other_validation_failures_are_not_turned_into_success(self):
        payload = e.resukisu_image_identity(self.target()) + b"\0susfs:\0NoMount:\0"
        for kwargs in ({"compiler_error": True}, {"dtb_error": True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(e.Blocked):
                self.compile_probe(payload, **kwargs)


if __name__ == '__main__':
    unittest.main()
