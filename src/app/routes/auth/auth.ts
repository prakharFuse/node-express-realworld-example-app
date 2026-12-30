import { expressjwt as jwt, UnauthorizedError } from 'express-jwt';
import * as express from 'express';
import { Jwt } from 'jsonwebtoken';
import { isTokenRevoked } from './auth.service';
import { TokenPayload } from './token-payload.model';

const getTokenFromHeaders = (req: express.Request): string | null => {
  if (
    (req.headers.authorization && req.headers.authorization.split(' ')[0] === 'Token') ||
    (req.headers.authorization && req.headers.authorization.split(' ')[0] === 'Bearer')
  ) {
    return req.headers.authorization.split(' ')[1];
  }
  return null;
};

const isRevoked = (req: express.Request, token: Jwt) =>
  isTokenRevoked(token.payload as TokenPayload);

const optionalJwt = jwt({
  secret: process.env.JWT_SECRET || 'superSecret',
  credentialsRequired: false,
  getToken: getTokenFromHeaders,
  algorithms: ['HS256'],
  isRevoked,
});

const auth = {
  required: jwt({
    secret: process.env.JWT_SECRET || 'superSecret',
    getToken: getTokenFromHeaders,
    algorithms: ['HS256'],
    isRevoked,
  }),
  // A revoked token is treated as anonymous; every other token error is still rejected.
  optional: (req: express.Request, res: express.Response, next: express.NextFunction) =>
    optionalJwt(req, res, (error?: unknown) => {
      if (error instanceof UnauthorizedError && error.code === 'revoked_token') {
        return next();
      }
      next(error);
    }),
};

export default auth;
