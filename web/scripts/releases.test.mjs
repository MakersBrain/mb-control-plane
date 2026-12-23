import assert from 'node:assert/strict';
import test from 'node:test';
import { releasePresentation } from '../src/lib/releases.ts';

test('only published, previous and failed releases can be deployed', () => {
  assert.equal(releasePresentation('published').deployable, true);
  assert.equal(releasePresentation('retained').deployable, true);
  assert.equal(releasePresentation('failed').deployable, true);
  assert.equal(releasePresentation('active').deployable, false);
  assert.equal(releasePresentation('upgrading').deployable, false);
  assert.equal(releasePresentation('unknown').deployable, false);
});

test('each status keeps a distinct operator label', () => {
  assert.equal(releasePresentation('published').label, 'Ready to deploy');
  assert.equal(releasePresentation('upgrading').label, 'Deploying');
  assert.equal(releasePresentation('active').label, 'Selected release');
  assert.equal(releasePresentation('retained').label, 'Previous release');
  assert.equal(releasePresentation('failed').label, 'Failed, rolled back');
  assert.equal(releasePresentation('unknown').label, 'Needs attention');
});
