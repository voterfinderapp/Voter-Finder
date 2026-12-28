import test from 'node:test';
import assert from 'node:assert/strict';
import { matchSlipConfigKey, resolveSlipOwnerUid, resolveSlipSaveTarget } from './scope';

test('superadmin reads default demo slip unless specific adminUid requested', () => {
  assert.equal(resolveSlipOwnerUid({ uid: 'SPR 1234', role: 'superadmin' }), 'default');
  assert.equal(resolveSlipOwnerUid({ uid: 'SPR 1234', role: 'superadmin' }, 'admin1@voterfind.com'), 'admin1@voterfind.com');
  assert.equal(resolveSlipOwnerUid({ uid: 'SPR 1234', role: 'superadmin' }, '   '), 'default');
});

test('admin always reads and saves only their own slip', () => {
  assert.equal(
    resolveSlipOwnerUid({ uid: 'admin1@voterfind.com', role: 'admin' }, 'admin2@voterfind.com'),
    'admin1@voterfind.com',
  );
  assert.equal(
    resolveSlipSaveTarget({ uid: 'admin1@voterfind.com', role: 'admin' }, 'admin2@voterfind.com'),
    'admin1@voterfind.com',
  );
  assert.equal(
    resolveSlipSaveTarget({ uid: 'admin1@voterfind.com', role: 'admin' }, 'default'),
    'admin1@voterfind.com',
  );
});

test('user reads parent admin slip or falls back to default, and cannot save', () => {
  assert.equal(
    resolveSlipOwnerUid({ uid: 'user1@voterfind.com', role: 'user', adminUid: 'admin1@voterfind.com' }, 'admin2@voterfind.com'),
    'admin1@voterfind.com',
  );
  assert.equal(
    resolveSlipOwnerUid({ uid: 'user1@voterfind.com', role: 'user', adminUid: null }),
    'default',
  );
  assert.equal(resolveSlipSaveTarget({ uid: 'user1@voterfind.com', role: 'user' }, 'admin1@voterfind.com'), null);
});

test('superadmin saves default demo or targeted admin slip', () => {
  assert.equal(resolveSlipSaveTarget({ uid: 'SPR 1234', role: 'superadmin' }), 'default');
  assert.equal(resolveSlipSaveTarget({ uid: 'SPR 1234', role: 'superadmin' }, 'admin2@voterfind.com'), 'admin2@voterfind.com');
});

test('matchSlipConfigKey matches exact, alias, and case-insensitive keys while ignoring default', () => {
  const keys = ['default', 'Admin1@VoterFind.com', 'legacy@test.com'];
  assert.equal(matchSlipConfigKey(keys, ['Admin1@VoterFind.com']), 'Admin1@VoterFind.com');
  assert.equal(matchSlipConfigKey(keys, ['  admin1@voterfind.com  ']), 'Admin1@VoterFind.com');
  assert.equal(matchSlipConfigKey(keys, ['new@test.com', 'LEGACY@test.com']), 'legacy@test.com');
  assert.equal(matchSlipConfigKey(keys, ['unknown@test.com']), null);
  assert.equal(matchSlipConfigKey(keys, ['default']), null);
});
