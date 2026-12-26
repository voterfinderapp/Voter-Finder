import assert from 'node:assert/strict';
import test from 'node:test';
import {
  formatActivityScopeSummary,
  mergeSearchedSerials,
  sanitizeSerialList,
} from './activity.ts';
import {
  revokeSessionToken,
  signSessionToken,
  verifySessionToken,
} from './session.ts';

test('sanitizeSerialList keeps compact safe serials and deduplicates', () => {
  const result = sanitizeSerialList([
    '0001',
    ' 0002 ',
    '0001',
    '০১২৩',
    '<script>alert(1)</script>',
    'A'.repeat(40),
    '',
    null,
    105,
  ]);
  assert.deepEqual(result, ['0001', '0002', '০১২৩', '105']);
});

test('mergeSearchedSerials keeps newest serials first without duplicates and caps storage', () => {
  const merged = mergeSearchedSerials(['0001', '0002', '0003'], ['0004', '0002']);
  assert.deepEqual(merged, ['0004', '0002', '0001', '0003']);

  const capped = mergeSearchedSerials(['0001', '0002', '0003'], ['0004', '0005'], 3);
  assert.deepEqual(capped, ['0004', '0005', '0001']);
});

test('formatActivityScopeSummary consolidates multi-ward/location access into one string', () => {
  assert.equal(
    formatActivityScopeSummary({
      assignedDivision: 'চট্টগ্রাম (Chattogram)',
      assignedDistrict: 'চট্টগ্রাম (Chattogram)',
      assignedUpazila: 'সাতকানিয়া (Satkania)',
      assignedUnion: 'সাতকানিয়া সদর',
      assignedWards: ['ওয়ার্ড ০১', 'ওয়ার্ড ০২', 'ওয়ার্ড ০৩'],
    }),
    'চট্টগ্রাম • সাতকানিয়া • সাতকানিয়া সদর • 3টি ওয়ার্ড',
  );
  assert.equal(
    formatActivityScopeSummary({
      assignedDivision: 'ALL',
      assignedDistrict: 'ALL',
      assignedUpazila: 'ALL',
      assignedUnion: 'ALL',
      assignedWards: 'ALL',
    }),
    'সকল এলাকা',
  );
});

test('revokeSessionToken invalidates session token immediately on logout or app close', () => {
  const token = signSessionToken('admin1@voterfind.com', 'admin');
  const valid = verifySessionToken(token);
  assert.equal(valid?.uid, 'admin1@voterfind.com');
  assert.ok(valid?.jti);

  const revoked = revokeSessionToken(token);
  assert.equal(revoked?.uid, 'admin1@voterfind.com');
  assert.equal(verifySessionToken(token), null);
});
