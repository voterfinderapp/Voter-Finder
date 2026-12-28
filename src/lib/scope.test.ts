import assert from 'node:assert/strict';
import test from 'node:test';
import {
  canAccessSection,
  clampWardsToParent,
  extractWardNumber,
  getEffectiveAccountScope,
  isSafeImageDataUrl,
  isVoterInScope,
  resolveDivisionForDistrict,
} from './scope.ts';

test('extractWardNumber normalizes Bengali and English ward strings', () => {
  assert.equal(extractWardNumber('ওয়ার্ড ০১'), '1');
  assert.equal(extractWardNumber('Ward 1'), '1');
  assert.equal(extractWardNumber('3no'), '3');
  assert.equal(extractWardNumber('ওয়ার্ড ১২'), '12');
});

test('getEffectiveAccountScope intersects user wards with parent admin wards', () => {
  const admin = {
    uid: 'admin@test.com',
    role: 'admin',
    assignedDivision: 'চট্টগ্রাম (Chattogram)',
    assignedDistrict: 'চট্টগ্রাম (Chattogram)',
    assignedUpazila: 'সাতকানিয়া (Satkania)',
    assignedAreaType: 'union',
    assignedUnion: 'সাতকানিয়া সদর',
    assignedWards: ['ওয়ার্ড ০১', 'ওয়ার্ড ০২', 'ওয়ার্ড ০৩'],
  };
  const user = {
    uid: 'user@test.com',
    role: 'user',
    adminUid: 'admin@test.com',
    assignedWards: ['ওয়ার্ড ০২', 'ওয়ার্ড ০৯'],
  };
  const scope = getEffectiveAccountScope(user, admin);
  assert.equal(scope.union, 'সাতকানিয়া সদর');
  assert.deepEqual(scope.wards, ['ওয়ার্ড ০২']);
});

test('isVoterInScope enforces division, district, upazila, union, and ward boundaries', () => {
  const scope = {
    division: 'চট্টগ্রাম (Chattogram)',
    district: 'চট্টগ্রাম (Chattogram)',
    upazila: 'সাতকানিয়া (Satkania)',
    areaType: 'union',
    union: 'সাতকানিয়া সদর',
    wards: ['ওয়ার্ড ০১'],
  };
  assert.equal(
    isVoterInScope(
      { district: 'চট্টগ্রাম (Chattogram)', upazila: 'সাতকানিয়া (Satkania)', union: 'সাতকানিয়া সদর', ward: 'ওয়ার্ড ০১' },
      scope,
    ),
    true,
  );
  assert.equal(
    isVoterInScope(
      { district: 'চট্টগ্রাম (Chattogram)', upazila: 'সাতকানিয়া (Satkania)', union: 'সাতকানিয়া সদর', ward: 'ওয়ার্ড ০২' },
      scope,
    ),
    false,
  );
  assert.equal(
    isVoterInScope(
      { district: 'ঢাকা (Dhaka)', upazila: 'সাভার (Savar)', union: 'আশুলিয়া', ward: 'ওয়ার্ড ০১' },
      scope,
    ),
    false,
  );

  // Division-only admin scope
  const divScope = {
    division: 'চট্টগ্রাম (Chattogram)',
    district: 'ALL',
    upazila: 'ALL',
    areaType: 'ALL',
    union: 'ALL',
    wards: 'ALL' as const,
  };
  assert.equal(resolveDivisionForDistrict('লোহাগাড়া / চট্টগ্রাম (Chattogram)'), 'চট্টগ্রাম (Chattogram)');
  assert.equal(
    isVoterInScope({ district: 'কক্সবাজার (Cox\'s Bazar)', upazila: 'টেকনাফ', union: 'সদর', ward: 'ওয়ার্ড ০১' }, divScope),
    true,
  );
  assert.equal(
    isVoterInScope({ district: 'ঢাকা (Dhaka)', upazila: 'সাভার (Savar)', union: 'আশুলিয়া', ward: 'ওয়ার্ড ০১' }, divScope),
    false,
  );
});

test('canAccessSection enforces strict RBAC matrix for superadmin, admin, and user', () => {
  for (const sec of ['search', 'voter-data', 'admin-control', 'user-control', 'user-activities', 'slip-design']) {
    assert.equal(canAccessSection('superadmin', sec), true);
  }
  assert.equal(canAccessSection('admin', 'search'), true);
  assert.equal(canAccessSection('admin', 'voter-data'), true);
  assert.equal(canAccessSection('admin', 'user-control'), true);
  assert.equal(canAccessSection('admin', 'slip-design'), true);
  assert.equal(canAccessSection('admin', 'admin-control'), false);
  assert.equal(canAccessSection('admin', 'user-activities'), false);

  assert.equal(canAccessSection('user', 'search'), true);
  assert.equal(canAccessSection('user', 'voter-data'), false);
  assert.equal(canAccessSection('user', 'admin-control'), false);
  assert.equal(canAccessSection('user', 'user-control'), false);
  assert.equal(canAccessSection('user', 'user-activities'), false);
  assert.equal(canAccessSection('user', 'slip-design'), false);
});

test('clampWardsToParent prevents users from exceeding admin wards', () => {
  assert.deepEqual(clampWardsToParent(['ওয়ার্ড ০১', 'ওয়ার্ড ০৮'], ['ওয়ার্ড ০১', 'ওয়ার্ড ০২']), ['ওয়ার্ড ০১']);
  assert.deepEqual(clampWardsToParent('ALL', ['ওয়ার্ড ০১', 'ওয়ার্ড ০২']), ['ওয়ার্ড ০১', 'ওয়ার্ড ০২']);
  assert.deepEqual(clampWardsToParent(['ওয়ার্ড ০৯'], ['ওয়ার্ড ০১', 'ওয়ার্ড ০২']), ['ওয়ার্ড ০১', 'ওয়ার্ড ০২']);
});

test('isSafeImageDataUrl allows image data URLs and blocks script/svg payloads', () => {
  assert.equal(isSafeImageDataUrl(null), true);
  assert.equal(isSafeImageDataUrl('data:image/png;base64,iVBORw0KGgo='), true);
  assert.equal(isSafeImageDataUrl('data:image/svg+xml;base64,PHN2Zz4='), false);
  assert.equal(isSafeImageDataUrl('javascript:alert(1)'), false);
});

test('isVoterInScope matches clean Bengali names with suffixes and chandrabindu', () => {
  const scope = {
    division: 'চট্টগ্রাম',
    district: 'চট্টগ্রাম',
    upazila: 'সাতকানিয়া',
    areaType: 'union',
    union: 'কেঁওচিয়া ইউনিয়ন',
    wards: ['১ নং ওয়ার্ড'],
  };
  assert.equal(
    isVoterInScope(
      { district: 'চট্টগ্রাম (Chattogram)', upazila: 'সাতকানিয়া (Satkania)', union: 'কেওচিয়া', ward: 'ওয়ার্ড ০১' },
      scope,
    ),
    true,
  );
  assert.equal(
    isVoterInScope(
      { district: 'ঢাকা (Dhaka)', upazila: 'সাভার (Savar)', union: 'আশুলিয়া', ward: 'ওয়ার্ড ০১' },
      { ...scope, division: 'ঢাকা', district: 'ঢাকা', upazila: 'সাভার', union: 'আশুলিয়া ইউনিয়ন' },
    ),
    true,
  );
});

