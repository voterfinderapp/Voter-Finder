import type { NextFunction, Request, Response } from 'express';
import { verifySessionToken, type SessionPayload } from '../lib/session.ts';

export interface AuthRequest extends Request {
  user?: SessionPayload;
}

export function requireAuth(req: AuthRequest, res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'লগইন করা প্রয়োজন।' });
    return;
  }
  const token = header.slice('Bearer '.length).trim();
  const payload = verifySessionToken(token);
  if (!payload) {
    res.status(401).json({ error: 'সেশনের মেয়াদ শেষ হয়েছে। আবার লগইন করুন।' });
    return;
  }
  req.user = payload;
  next();
}
