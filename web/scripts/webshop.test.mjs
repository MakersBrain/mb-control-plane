import assert from 'node:assert/strict';
import test from 'node:test';
import { webshopPresence } from '../src/lib/webshop.ts';

test('the webshop is on only when its module is enabled', () => {
  assert.equal(webshopPresence('enabled').on, true);
  for (const state of ['available', 'requested', 'installing', 'failed', 'restricting', 'restricted', 'unavailable', undefined]) {
    assert.equal(webshopPresence(state).on, false, state);
  }
});

test('each state says plainly where the webshop stands', () => {
  assert.equal(webshopPresence('enabled').label, 'On');
  assert.equal(webshopPresence('available').label, 'Off');
  assert.equal(webshopPresence('restricted').label, 'Off');
  assert.equal(webshopPresence('requested').label, 'Turning on');
  assert.equal(webshopPresence('installing').label, 'Turning on');
  assert.equal(webshopPresence('restricting').label, 'Turning off');
  assert.equal(webshopPresence('failed').label, 'Not turned on');
  assert.equal(webshopPresence('unavailable').label, 'Not available');
});
