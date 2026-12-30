import prismaMock from '../prisma-mock';
import '../jwt-secret';
import express from 'express';
import { Server } from 'http';
import * as jwt from 'jsonwebtoken';
import { AddressInfo } from 'net';
import routes from '../../app/routes/routes';
import generateToken from '../../app/routes/auth/token.utils';

const USER_ID = 1;

let server: Server;
let baseUrl: string;
let userExists: boolean;
let tokenVersion: number;
let revokedTokenIds: Set<string>;

const request = (
  method: string,
  path: string,
  token?: string,
  scheme = 'Token'
) =>
  fetch(`${baseUrl}${path}`, {
    method,
    headers: token ? { Authorization: `${scheme} ${token}` } : {},
  });

// The payload the previous release signed: no `tokenVersion` and no `jti`.
const signOlderToken = (ageInSeconds: number) =>
  jwt.sign(
    {
      user: { id: USER_ID },
      iat: Math.floor(Date.now() / 1000) - ageInSeconds,
    },
    process.env.JWT_SECRET,
    { expiresIn: '60d' }
  );

beforeAll((done) => {
  server = express()
    .use(routes)
    .listen(0, () => {
      baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
      done();
    });
});

afterAll((done) => {
  server.closeAllConnections();
  server.close(done);
});

beforeEach(() => {
  userExists = true;
  tokenVersion = 0;
  revokedTokenIds = new Set();

  // @ts-ignore
  prismaMock.user.findUnique.mockImplementation((async () =>
    userExists
      ? {
          id: USER_ID,
          email: 'user@example.test',
          username: 'fake-user',
          bio: null,
          image: null,
          tokenVersion,
        }
      : null) as any);
  prismaMock.user.update.mockImplementation((async () => {
    tokenVersion += 1;
    return { id: USER_ID };
  }) as any);
  // @ts-ignore
  prismaMock.revokedToken.findUnique.mockImplementation((async ({ where }) =>
    revokedTokenIds.has(where.jti) ? { jti: where.jti } : null) as any);
  prismaMock.revokedToken.upsert.mockImplementation((async ({ where }) => {
    revokedTokenIds.add(where.jti);
  }) as any);
  prismaMock.revokedToken.deleteMany.mockResolvedValue({ count: 0 });
  // @ts-ignore
  prismaMock.tag.findMany.mockResolvedValue([]);
});

describe('POST /api/users/logout', () => {
  test('should return 204', async () => {
    const token = generateToken(USER_ID, 0);

    const response = await request('POST', '/api/users/logout', token);

    expect(response.status).toBe(204);
  });

  test.each(['Token', 'Bearer'])(
    'should reject the logged out token sent as %s',
    async (scheme) => {
      const token = generateToken(USER_ID, 0);
      await request('POST', '/api/users/logout', token);

      const response = await request('GET', '/api/user', token, scheme);

      expect(response.status).toBe(401);
    }
  );

  test('should reject a token renewed before the logout', async () => {
    const token = generateToken(USER_ID, 0);
    const { user } = await (await request('GET', '/api/user', token)).json();
    await request('POST', '/api/users/logout', token);

    const response = await request('GET', '/api/user', user.token);

    expect(response.status).toBe(401);
  });

  test('should keep another session of the same user working', async () => {
    const token = generateToken(USER_ID, 0);
    const otherToken = generateToken(USER_ID, 0);
    await request('POST', '/api/users/logout', token);

    const response = await request('GET', '/api/user', otherToken);

    expect(response.status).toBe(200);
  });

  test('should treat the logged out token as anonymous on an optional endpoint', async () => {
    const token = generateToken(USER_ID, 0);
    await request('POST', '/api/users/logout', token);

    const response = await request('GET', '/api/tags', token);

    expect(response.status).toBe(200);
    expect(prismaMock.tag.findMany.mock.calls[0][0].where).toEqual({
      articles: { some: { author: { OR: [{ demo: true }] } } },
    });
  });

  test('should still reject a malformed token on an optional endpoint', async () => {
    const response = await request('GET', '/api/tags', 'not-a-jwt');

    expect(response.status).toBe(401);
  });

  test('should return 401 on a second logout', async () => {
    const token = generateToken(USER_ID, 0);
    await request('POST', '/api/users/logout', token);

    const response = await request('POST', '/api/users/logout', token);

    expect(response.status).toBe(401);
  });

  test('should return 401 without an authorization header', async () => {
    const response = await request('POST', '/api/users/logout');

    expect(response.status).toBe(401);
  });
});

describe('POST /api/users/logout-all', () => {
  test('should return 204 and reject every earlier session', async () => {
    const token = generateToken(USER_ID, 0);
    const otherToken = generateToken(USER_ID, 0);

    const response = await request('POST', '/api/users/logout-all', token);

    expect(response.status).toBe(204);
    expect((await request('GET', '/api/user', token)).status).toBe(401);
    expect((await request('GET', '/api/user', otherToken)).status).toBe(401);
  });

  test('should accept a token issued with the new version', async () => {
    await request('POST', '/api/users/logout-all', generateToken(USER_ID, 0));

    const response = await request(
      'GET',
      '/api/user',
      generateToken(USER_ID, 1)
    );

    expect(response.status).toBe(200);
  });

  test('should return 401 without an authorization header', async () => {
    const response = await request('POST', '/api/users/logout-all');

    expect(response.status).toBe(401);
  });
});

describe('tokens issued before logout existed', () => {
  test('should stay valid', async () => {
    const response = await request('GET', '/api/user', signOlderToken(60));

    expect(response.status).toBe(200);
  });

  test('should be logged out together with its renewed copy only', async () => {
    const token = signOlderToken(60);
    const otherToken = signOlderToken(120);
    const { user } = await (await request('GET', '/api/user', token)).json();

    await request('POST', '/api/users/logout', token);

    expect((await request('GET', '/api/user', token)).status).toBe(401);
    expect((await request('GET', '/api/user', user.token)).status).toBe(401);
    expect((await request('GET', '/api/user', otherToken)).status).toBe(200);
  });

  test('should be rejected after logging out everywhere', async () => {
    const token = signOlderToken(60);
    await request('POST', '/api/users/logout-all', generateToken(USER_ID, 0));

    const response = await request('GET', '/api/user', token);

    expect(response.status).toBe(401);
  });
});

describe('revocation check failures', () => {
  test('should return 401 for the token of a deleted user', async () => {
    const token = generateToken(USER_ID, 0);
    userExists = false;

    const response = await request('GET', '/api/user', token);

    expect(response.status).toBe(401);
  });

  test('should return 500 when the denylist cannot be read', async () => {
    prismaMock.revokedToken.findUnique.mockRejectedValue(
      new Error('database unavailable')
    );

    const response = await request(
      'GET',
      '/api/tags',
      generateToken(USER_ID, 0)
    );

    expect(response.status).toBe(500);
    expect(prismaMock.tag.findMany).not.toHaveBeenCalled();
  });
});
