import { sql } from 'drizzle-orm';
import { integer, jsonb, pgTable, serial, text, timestamp } from 'drizzle-orm/pg-core';

export const users = pgTable('users', {
  id: serial('id').primaryKey(),
  uid: text('uid').notNull().unique(), // Firebase Auth UID
  email: text('email').notNull(),
  displayName: text('display_name'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const accounts = pgTable('accounts', {
  uid: text('uid').primaryKey(),
  firebaseUid: text('firebase_uid').unique(),
  username: text('username').notNull().unique(),
  email: text('email'),
  role: text('role').notNull(), // 'superadmin' | 'admin' | 'user'
  name: text('name').notNull(),
  dob: text('dob'),
  phone: text('phone'),
  adminUid: text('admin_uid'),
  adminPinHash: text('admin_pin_hash'),
  assignedDivision: text('assigned_division').notNull().default('ALL'),
  assignedDistrict: text('assigned_district').notNull().default('ALL'),
  assignedUpazila: text('assigned_upazila').notNull().default('ALL'),
  assignedAreaType: text('assigned_area_type').notNull().default('ALL'),
  assignedUnion: text('assigned_union').notNull().default('ALL'),
  assignedWards: jsonb('assigned_wards').$type<string[] | 'ALL'>().notNull().default(sql`'"ALL"'::jsonb`),
  assignedWard: text('assigned_ward').notNull().default('ALL'),
  status: text('status').notNull().default('pending'), // 'active' | 'pending' | 'paused'
  avatarInitial: text('avatar_initial').notNull().default('V'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const masterVoters = pgTable('master_voters', {
  id: text('id').primaryKey(),
  serialNo: text('serial_no').notNull(),
  voterNo: text('voter_no').notNull(),
  name: text('name').notNull(),
  nameEn: text('name_en'),
  gType: text('g_type').notNull().default('পিতা'),
  guardian: text('guardian').notNull(),
  guardianEn: text('guardian_en'),
  mother: text('mother'),
  dob: text('dob').notNull(),
  gender: text('gender'),
  district: text('district').notNull(),
  upazila: text('upazila').notNull(),
  union: text('union').notNull(),
  ward: text('ward').notNull(),
  address: text('address').notNull(),
  center: text('center').notNull(),
  createdByUid: text('created_by_uid'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const slipConfigs = pgTable('slip_configs', {
  adminUid: text('admin_uid').primaryKey(),
  templateId: integer('template_id').notNull().default(1),
  secondaryTemplateId: integer('secondary_template_id').notNull().default(2),
  orientation: text('orientation').notNull().default('portrait'),
  electionTitle: text('election_title').notNull(),
  candidateName: text('candidate_name').notNull(),
  candidateRole: text('candidate_role').notNull(),
  markaName: text('marka_name').notNull(),
  markaPreset: text('marka_preset').notNull().default('pineapple'),
  slogan: text('slogan').notNull(),
  candidatePhoto: text('candidate_photo'),
  markaPhoto: text('marka_photo'),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export type DbUser = typeof users.$inferSelect;
export type DbAccount = typeof accounts.$inferSelect;
export type DbVoter = typeof masterVoters.$inferSelect;
export type DbSlipConfig = typeof slipConfigs.$inferSelect;
