import assert from 'node:assert/strict';
import test from 'node:test';
import { releasePresentation, workshopPresentation } from '../src/lib/releases.ts';

test('a prepared release cannot be deployed again while a fleet run exists', () => {
  for (const fleet of ['preflighting', 'preparing', 'paused', 'activating', 'active', 'failed']) {
    assert.notEqual(releasePresentation('prepared', fleet, 'succeeded').label, 'Ready to deploy', fleet);
  }
  assert.equal(releasePresentation('prepared', null, 'succeeded').label, 'Ready to deploy');
});

test('checking and reconciliation override prepared status', () => {
  const queued = releasePresentation('prepared', null, 'pending');
  assert.equal(queued.label, 'Waiting for checks');
  assert.equal(queued.tone, 'pending');
  assert.notEqual(queued.label, 'Ready to deploy');
  assert.match(queued.message, /queued and have not started/);
  assert.match(queued.message, /run automatically/);
  assert.equal(releasePresentation('prepared', null, 'in_flight').label, 'Checking');
  for (const failure of ['dead_letter', 'awaiting_reconciliation']) {
    assert.equal(releasePresentation('prepared', null, failure).label, 'Needs attention');
    assert.equal(releasePresentation('prepared', 'preparing', 'succeeded', failure).label, 'Needs attention');
  }
});

test('terminal release evidence takes precedence over historical operation failures', () => {
  assert.equal(releasePresentation('active', 'active', 'succeeded', 'awaiting_reconciliation').label, 'Selected release');
  assert.equal(releasePresentation('retained', 'active', 'dead_letter', 'dead_letter').label, 'Previous release');
});

test('deployment and recovery states retain distinct operator meanings', () => {
  assert.equal(releasePresentation('prepared', 'activating', 'succeeded', 'in_flight').label, 'Deploying');
  assert.equal(workshopPresentation('prepared').label, 'Awaiting activation');
  assert.equal(workshopPresentation('restoring').label, 'Restoring');
  assert.equal(workshopPresentation('rolled_back').label, 'Restored');
  assert.equal(workshopPresentation('failed').label, 'Needs attention');
  assert.equal(workshopPresentation('superseded').label, 'Previous release');
  assert.equal(workshopPresentation('unknown').label, 'Needs attention');
});

const { releaseBuildIntent, completeReleaseBuildIntent, buildPresentation } = await import('../src/lib/release-builds.ts');

test('ambiguous build and import retries retain their intent across reloads', () => {
  const entries = new Map();
  const storage = { getItem: (key) => entries.get(key) ?? null, setItem: (key, value) => entries.set(key, value), removeItem: (key) => entries.delete(key) };
  assert.equal(releaseBuildIntent(storage, 'dispatch', () => 'first'), 'first');
  assert.equal(releaseBuildIntent(storage, 'dispatch', () => 'duplicate'), 'first');
  assert.equal(releaseBuildIntent(storage, 'import:42', () => 'import'), 'import');
  assert.equal(releaseBuildIntent(storage, 'import:42', () => 'duplicate'), 'import');
  assert.equal(releaseBuildIntent(storage, 'import:43', () => 'other'), 'other');
  completeReleaseBuildIntent(storage, 'dispatch');
  assert.equal(releaseBuildIntent(storage, 'dispatch', () => 'new-intent'), 'new-intent');
  assert.equal(releaseBuildIntent(storage, 'import:42', () => 'duplicate'), 'import');
});

test('build completion requires successful evidence', () => {
  assert.equal(buildPresentation('queued', null).label, 'Queued');
  assert.equal(buildPresentation('in_progress', null).label, 'Building');
  assert.equal(buildPresentation('completed', 'failure').label, 'Build failed');
  assert.equal(buildPresentation('completed', 'cancelled').label, 'Cancelled');
  assert.equal(buildPresentation('completed', null).label, 'Build failed');
  assert.equal(buildPresentation('completed', 'success').label, 'Build complete');
});

const { canBuildRelease, canStartLocalBuild, localBuildPresentation } = await import('../src/lib/local-release-builds.ts');

test('local builds require explicit mutation authority and an available builder', () => {
  assert.equal(canBuildRelease(['auditor']), false);
  assert.equal(canBuildRelease(['security_responder']), false);
  assert.equal(canBuildRelease(), false);
  assert.equal(canBuildRelease(['release_operator']), true);
  assert.equal(canBuildRelease(['technical_admin']), true);
  assert.equal(canStartLocalBuild(true, ['release_operator'], [], false, ''), true);
  assert.equal(canStartLocalBuild(false, ['release_operator'], [], false, ''), false);
  assert.equal(canStartLocalBuild(true, ['auditor'], [], false, ''), false);
  assert.equal(canStartLocalBuild(true, ['release_operator'], [], true, ''), false);
  assert.equal(canStartLocalBuild(true, ['release_operator'], [], false, 'stale'), false);
});

test('local progress keeps unfinished and unknown jobs from spawning another build', () => {
  for (const status of ['queued', 'snapshotting', 'building', 'checking', 'unknown']) {
    assert.equal(localBuildPresentation(status).active, true, status);
    assert.equal(canStartLocalBuild(true, ['release_operator'], [{ status }], false, ''), false, status);
  }
  assert.equal(localBuildPresentation('snapshotting').label, 'Saving source snapshot');
  assert.equal(localBuildPresentation('checking').label, 'Checking release');
  assert.equal(localBuildPresentation('ready').label, 'Release added');
  assert.equal(localBuildPresentation('failed').label, 'Build failed');
  assert.equal(localBuildPresentation('unknown').label, 'Needs attention');
  assert.equal(canStartLocalBuild(true, ['release_operator'], [{ status: 'ready' }, { status: 'failed' }], false, ''), true);
});

test('local build retries reuse their durable intent without consuming the CI intent', () => {
  const entries = new Map();
  const storage = { getItem: (key) => entries.get(key) ?? null, setItem: (key, value) => entries.set(key, value), removeItem: (key) => entries.delete(key) };
  assert.equal(releaseBuildIntent(storage, 'local', () => 'local-build'), 'local-build');
  assert.equal(releaseBuildIntent(storage, 'dispatch', () => 'ci-build'), 'ci-build');
  assert.equal(releaseBuildIntent(storage, 'local', () => 'duplicate-local'), 'local-build');
  completeReleaseBuildIntent(storage, 'local');
  assert.equal(releaseBuildIntent(storage, 'local', () => 'next-local'), 'next-local');
  assert.equal(releaseBuildIntent(storage, 'dispatch', () => 'duplicate-ci'), 'ci-build');
});

 test('selected release reflects shared runtime quarantine and maintenance', () => {
  assert.equal(releasePresentation('active', null, 'succeeded', null, 'quarantined').label, 'Recovery required');
  assert.equal(releasePresentation('active', null, 'succeeded', null, 'maintenance').label, 'Maintenance');
  assert.equal(releasePresentation('active', null, 'succeeded', null, 'unobserved').label, 'Selected release');
});
