import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildGeoIlikePattern,
  buildWardOrClause,
  compareSerialNo,
  genderLabelBn,
  getDefaultVoterDataFilter,
  normalizeGender,
  resolvePagination,
  sanitizePostgrestFilterTerm,
} from './voter-query.ts';

test('normalizeGender and genderLabelBn handle Bengali and English inputs', () => {
  assert.equal(normalizeGender('male'), 'male');
  assert.equal(normalizeGender('পুরুষ'), 'male');
  assert.equal(normalizeGender('M'), 'male');
  assert.equal(normalizeGender('female'), 'female');
  assert.equal(normalizeGender('মহিলা'), 'female');
  assert.equal(normalizeGender('নারী'), 'female');
  assert.equal(normalizeGender(''), null);
  assert.equal(normalizeGender('other'), null);

  assert.equal(genderLabelBn('male'), 'পুরুষ');
  assert.equal(genderLabelBn('পুরুষ'), 'পুরুষ');
  assert.equal(genderLabelBn('female'), 'মহিলা');
  assert.equal(genderLabelBn(null), '');
});

test('sanitizePostgrestFilterTerm strips filter control characters', () => {
  assert.equal(sanitizePostgrestFilterTerm('রহিম,name.eq.x()'), 'রহিম name.eq.x');
  assert.equal(sanitizePostgrestFilterTerm('  %foo*bar\\baz  '), 'foo bar baz');
});

test('buildGeoIlikePattern strips suffixes and handles chandrabindu', () => {
  assert.equal(buildGeoIlikePattern('সাতকানিয়া (Satkania)'), '%সাতকানিয়া%');
  assert.equal(buildGeoIlikePattern('কেঁওচিয়া ইউনিয়ন'), '%কে%ওচিয়া%');
  assert.equal(buildGeoIlikePattern('ALL'), null);
});

test('buildWardOrClause matches Bengali and English ward 1 without matching ward 10', () => {
  const clause = buildWardOrClause('১ নং ওয়ার্ড');
  assert.ok(clause);
  assert.ok(clause.includes('ward.eq.1'));
  assert.ok(clause.includes('ward.eq.01'));
  assert.ok(clause.includes('ward.eq.১'));
  assert.ok(clause.includes('ward.ilike.১ নং%'));
  assert.ok(clause.includes('ward.ilike.ওয়ার্ড ০১'));
  assert.ok(!clause.includes('10'));
});

test('resolvePagination clamps page and pageSize cleanly', () => {
  assert.deepEqual(resolvePagination('1', '50'), { page: 1, pageSize: 50, from: 0, to: 49 });
  assert.deepEqual(resolvePagination('3', '25'), { page: 3, pageSize: 25, from: 50, to: 74 });
  assert.deepEqual(resolvePagination('0', '999'), { page: 1, pageSize: 100, from: 0, to: 99 });
});

test('compareSerialNo sorts numeric Bengali and English serials naturally', () => {
  assert.ok(compareSerialNo('2', '10', 'asc') < 0);
  assert.ok(compareSerialNo('১০', '২', 'asc') > 0);
  assert.ok(compareSerialNo('0001', '0009', 'desc') > 0);
});

test('getDefaultVoterDataFilter returns insert order for superadmin and first ward male for admin', () => {
  const superDefault = getDefaultVoterDataFilter('superadmin', {
    division: 'ALL',
    district: 'ALL',
    upazila: 'ALL',
    areaType: 'ALL',
    union: 'ALL',
    wards: 'ALL',
  });
  assert.equal(superDefault.sort, 'created_asc');
  assert.equal(superDefault.gender, '');
  assert.equal(superDefault.ward, '');

  const adminDefault = getDefaultVoterDataFilter('admin', {
    division: 'চট্টগ্রাম',
    district: 'চট্টগ্রাম',
    upazila: 'সাতকানিয়া',
    areaType: 'union',
    union: 'কেঁওচিয়া ইউনিয়ন',
    wards: ['৩ নং ওয়ার্ড', '৫ নং ওয়ার্ড'],
  });
  assert.equal(adminDefault.sort, 'serial_asc');
  assert.equal(adminDefault.gender, 'male');
  assert.equal(adminDefault.ward, '৩ নং ওয়ার্ড');
});
