import test from 'node:test';
import assert from 'node:assert/strict';
import {
  isValidOtpCode,
  matchesAdminIdentity,
  normalizeDob,
  normalizePhone,
  validateStrongPassword,
} from './auth-validation';

test('validateStrongPassword enforces >6 chars with lower, upper, digit, and symbol', () => {
  // Too short (6 chars even with all classes)
  assert.equal(validateStrongPassword('Aa1@bc').ok, false);
  // Missing lowercase
  assert.equal(validateStrongPassword('AA1@BCD').ok, false);
  // Missing uppercase
  assert.equal(validateStrongPassword('aa1@bcd').ok, false);
  // Missing digit
  assert.equal(validateStrongPassword('Aa@bcde').ok, false);
  // Missing symbol
  assert.equal(validateStrongPassword('Aa1bcde').ok, false);
  // Whitespace alone does not count as symbol
  assert.equal(validateStrongPassword('Aa1 bcd').ok, false);
  // Valid 7-char password with all required classes
  assert.equal(validateStrongPassword('Aa1@bcd').ok, true);
  // Valid longer password
  assert.equal(validateStrongPassword('Voter#2026').ok, true);
});

test('normalizeDob and normalizePhone normalize common formats and Bengali digits', () => {
  assert.equal(normalizeDob('1995-08-14'), '1995-08-14');
  assert.equal(normalizeDob('14/08/1995'), '1995-08-14');
  assert.equal(normalizeDob('১৪/০৮/১৯৯৫'), '1995-08-14');
  assert.equal(normalizeDob('5-3-1990'), '1990-03-05');

  assert.equal(normalizePhone('01812-222333'), '01812222333');
  assert.equal(normalizePhone('+8801812 222333'), '01812222333');
  assert.equal(normalizePhone('০১৮১২-২২২৩৩৩'), '01812222333');
});

test('isValidOtpCode accepts 6-8 digit numeric codes including Bengali digits', () => {
  assert.equal(isValidOtpCode('123456'), true);
  assert.equal(isValidOtpCode('12345678'), true);
  assert.equal(isValidOtpCode('১২৩৪৫৬'), true);
  assert.equal(isValidOtpCode('12345'), false);
  assert.equal(isValidOtpCode('123456789'), false);
  assert.equal(isValidOtpCode('12ab56'), false);
});

test('matchesAdminIdentity verifies admin role and all 4 fields strictly', () => {
  const admin = {
    uid: 'admin1@voterfind.com',
    username: 'admin1@voterfind.com',
    email: 'admin1@voterfind.com',
    role: 'admin',
    name: 'হাজী আব্দুল করিম',
    dob: '1985-05-14',
    phone: '01812-222333',
  };

  assert.equal(
    matchesAdminIdentity(admin, {
      name: 'হাজী   আব্দুল করিম',
      dob: '14/05/1985',
      phone: '+8801812222333',
      email: 'ADMIN1@voterfind.com',
    }),
    true,
  );

  // Wrong DOB
  assert.equal(
    matchesAdminIdentity(admin, {
      name: 'হাজী আব্দুল করিম',
      dob: '1985-05-15',
      phone: '01812222333',
      email: 'admin1@voterfind.com',
    }),
    false,
  );

  // Missing DOB on stored account must not bypass check
  assert.equal(
    matchesAdminIdentity(
      { ...admin, dob: null },
      {
        name: 'হাজী আব্দুল করিম',
        dob: '1985-05-14',
        phone: '01812222333',
        email: 'admin1@voterfind.com',
      },
    ),
    false,
  );

  // Regular user account must never match admin forgot flow
  assert.equal(
    matchesAdminIdentity(
      { ...admin, role: 'user' },
      {
        name: 'হাজী আব্দুল করিম',
        dob: '1985-05-14',
        phone: '01812222333',
        email: 'admin1@voterfind.com',
      },
    ),
    false,
  );
});
