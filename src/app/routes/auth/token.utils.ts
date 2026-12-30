import { randomUUID } from 'crypto';
import * as jwt from 'jsonwebtoken';
import { TokenPayload } from './token-payload.model';

export const TOKEN_LIFETIME_SECONDS = 60 * 24 * 60 * 60;

const generateToken = (
  id: number,
  tokenVersion: number,
  jti: string = randomUUID()
): string =>
  jwt.sign(
    { user: { id }, tokenVersion },
    process.env.JWT_SECRET || 'superSecret',
    {
      expiresIn: TOKEN_LIFETIME_SECONDS,
      jwtid: jti,
    }
  );

// Tokens issued before `jti` existed are identified by their user and issue time.
export const getTokenId = (token: TokenPayload): string =>
  token.jti ?? `legacy:${token.user?.id}:${token.iat}`;

// Reuses the caller's version and id, so a renewal cannot outlive a logout.
export const renewToken = (token: TokenPayload): string =>
  generateToken(token.user?.id, token.tokenVersion ?? 0, getTokenId(token));

export default generateToken;
