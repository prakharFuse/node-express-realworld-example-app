import prismaMock from '../prisma-mock';
import '../jwt-secret';
import express from 'express';
import { Server } from 'http';
import { AddressInfo } from 'net';
import routes from '../../app/routes/routes';
import generateToken from '../../app/routes/auth/token.utils';

const USER_ID = 1;

let server: Server;
let baseUrl: string;
let tokenVersion: number;
let revokedTokenIds: Set<string>;

const request = (method: string, path: string, token?: string, scheme = 'Token') =>
  fetch(`${baseUrl}${path}`, {
    method,
    headers: token ? { Authorization: `${scheme} ${token}` } : {},
  });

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
  tokenVersion = 0;
  revokedTokenIds = new Set();

  // @ts-ignore
  prismaMock.user.findUnique.mockImplementation(async () => ({
    id: USER_ID,
    email: 'user@example.test',
    username: 'fake-user',
    bio: null,
    image: null,
    tokenVersion,
  }));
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
    },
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
