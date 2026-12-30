import * as bcrypt from 'bcryptjs';
import * as jwt from 'jsonwebtoken';
import prismaMock from '../prisma-mock';
import {
  createUser,
  getCurrentUser,
  login,
  logout,
  updateUser,
} from '../../app/routes/auth/auth.service';
import { TokenPayload } from '../../app/routes/auth/token-payload.model';

const decode = (token: string) => jwt.decode(token) as TokenPayload;

const mockLoginUser = async (tokenVersion: number) => {
  // @ts-ignore
  prismaMock.user.findUnique.mockResolvedValue({
    id: 123,
    username: 'RealWorld',
    email: 'realworld@me',
    password: await bcrypt.hash('1234', 10),
    bio: null,
    image: null,
    demo: false,
    tokenVersion,
  });
};

describe('AuthService', () => {
  describe('createUser', () => {
    test('should create new user ', async () => {
      // Given
      const user = {
        id: 123,
        username: 'RealWorld',
        email: 'realworld@me',
        password: '1234',
      };

      const mockedResponse = {
        id: 123,
        username: 'RealWorld',
        email: 'realworld@me',
        password: '1234',
        bio: null,
        image: null,
        token: '',
        demo: false,
        tokenVersion: 0,
      };

      // When
      // @ts-ignore
      prismaMock.user.create.mockResolvedValue(mockedResponse);

      // Then
      await expect(createUser(user)).resolves.toHaveProperty('token');
    });

    test('should throw an error when creating new user with empty username ', async () => {
      // Given
      const user = {
        id: 123,
        username: ' ',
        email: 'realworld@me',
        password: '1234',
      };

      // Then
      const error = String({ errors: { username: ["can't be blank"] } });
      await expect(createUser(user)).rejects.toThrow(error);
    });

    test('should throw an error when creating new user with empty email ', async () => {
      // Given
      const user = {
        id: 123,
        username: 'RealWorld',
        email: '  ',
        password: '1234',
      };

      // Then
      const error = String({ errors: { email: ["can't be blank"] } });
      await expect(createUser(user)).rejects.toThrow(error);
    });

    test('should throw an error when creating new user with empty password ', async () => {
      // Given
      const user = {
        id: 123,
        username: 'RealWorld',
        email: 'realworld@me',
        password: ' ',
      };

      // Then
      const error = String({ errors: { password: ["can't be blank"] } });
      await expect(createUser(user)).rejects.toThrow(error);
    });

    test('should throw an exception when creating a new user with already existing user on same username ', async () => {
      // Given
      const user = {
        id: 123,
        username: 'RealWorld',
        email: 'realworld@me',
        password: '1234',
      };

      const mockedExistingUser = {
        id: 123,
        username: 'RealWorld',
        email: 'realworld@me',
        password: '1234',
        bio: null,
        image: null,
        token: '',
        demo: false,
        tokenVersion: 0,
      };

      // When
      prismaMock.user.findUnique.mockResolvedValue(mockedExistingUser);

      // Then
      const error = { email: ['has already been taken'] }.toString();
      await expect(createUser(user)).rejects.toThrow(error);
    });
  });

  describe('login', () => {
    test('should return a token', async () => {
      // Given
      const user = {
        email: 'realworld@me',
        password: '1234',
      };

      const hashedPassword = await bcrypt.hash(user.password, 10);

      const mockedResponse = {
        id: 123,
        username: 'RealWorld',
        email: 'realworld@me',
        password: hashedPassword,
        bio: null,
        image: null,
        token: '',
        demo: false,
        tokenVersion: 0,
      };

      // When
      prismaMock.user.findUnique.mockResolvedValue(mockedResponse);

      // Then
      await expect(login(user)).resolves.toHaveProperty('token');
    });

    test('should throw an error when the email is empty', async () => {
      // Given
      const user = {
        email: ' ',
        password: '1234',
      };

      // Then
      const error = String({ errors: { email: ["can't be blank"] } });
      await expect(login(user)).rejects.toThrow(error);
    });

    test('should throw an error when the password is empty', async () => {
      // Given
      const user = {
        email: 'realworld@me',
        password: ' ',
      };

      // Then
      const error = String({ errors: { password: ["can't be blank"] } });
      await expect(login(user)).rejects.toThrow(error);
    });

    test('should throw an error when no user is found', async () => {
      // Given
      const user = {
        email: 'realworld@me',
        password: '1234',
      };

      // When
      prismaMock.user.findUnique.mockResolvedValue(null);

      // Then
      const error = String({ errors: { 'email or password': ['is invalid'] } });
      await expect(login(user)).rejects.toThrow(error);
    });

    test('should throw an error if the password is wrong', async () => {
      // Given
      const user = {
        email: 'realworld@me',
        password: '1234',
      };

      const hashedPassword = await bcrypt.hash('4321', 10);

      const mockedResponse = {
        id: 123,
        username: 'Gerome',
        email: 'realworld@me',
        password: hashedPassword,
        bio: null,
        image: null,
        token: '',
        demo: false,
        tokenVersion: 0,
      };

      // When
      prismaMock.user.findUnique.mockResolvedValue(mockedResponse);

      // Then
      const error = String({ errors: { 'email or password': ['is invalid'] } });
      await expect(login(user)).rejects.toThrow(error);
    });
  });

  describe('getCurrentUser', () => {
    test('should return a token', async () => {
      // Given
      const id = 123;

      const mockedResponse = {
        id: 123,
        username: 'RealWorld',
        email: 'realworld@me',
        password: '1234',
        bio: null,
        image: null,
        token: '',
        demo: false,
        tokenVersion: 0,
      };

      // When
      prismaMock.user.findUnique.mockResolvedValue(mockedResponse);

      // Then
      await expect(getCurrentUser(id, { user: { id } })).resolves.toHaveProperty('token');
    });
  });

  describe('updateUser', () => {
    test('should return a token', async () => {
      // Given
      const user = {
        id: 123,
        username: 'RealWorld',
        email: 'realworld@me',
        password: '1234',
      };

      const mockedResponse = {
        id: 123,
        username: 'RealWorld',
        email: 'realworld@me',
        password: '1234',
        bio: null,
        image: null,
        token: '',
        demo: false,
        tokenVersion: 0,
      };

      // When
      prismaMock.user.update.mockResolvedValue(mockedResponse);

      // Then
      await expect(updateUser(user, user.id, { user: { id: user.id } })).resolves.toHaveProperty('token');
    });
  });

  describe('token session', () => {
    const credentials = { email: 'realworld@me', password: '1234' };

    test('should sign the token version and a session id on login', async () => {
      await mockLoginUser(3);

      const { token } = await login(credentials);

      expect(decode(token).tokenVersion).toBe(3);
      expect(decode(token).jti).toEqual(expect.any(String));
      expect(decode(token).jti).not.toBe('');
    });

    test('should give each login its own session id', async () => {
      await mockLoginUser(0);

      const first = await login(credentials);
      const second = await login(credentials);

      expect(decode(first.token).jti).not.toBe(decode(second.token).jti);
    });

    test('should not expose the token version on login', async () => {
      await mockLoginUser(3);

      await expect(login(credentials)).resolves.not.toHaveProperty('tokenVersion');
    });

    test('should not expose the token version on createUser', async () => {
      // @ts-ignore
      prismaMock.user.create.mockResolvedValue({
        id: 123,
        username: 'RealWorld',
        email: 'realworld@me',
        bio: null,
        image: null,
        tokenVersion: 0,
      });

      await expect(createUser({ username: 'RealWorld', ...credentials })).resolves.not.toHaveProperty(
        'tokenVersion',
      );
    });

    test('should keep the session id and version of the caller on renewal', async () => {
      // @ts-ignore
      prismaMock.user.findUnique.mockResolvedValue({ id: 123, tokenVersion: 5 });

      const { token } = await getCurrentUser(123, {
        user: { id: 123 },
        tokenVersion: 2,
        jti: 'session-a',
      });

      expect(decode(token)).toMatchObject({ jti: 'session-a', tokenVersion: 2 });
    });
  });

  describe('logout', () => {
    const now = new Date('2030-01-01T00:00:00.000Z');
    const session = { user: { id: 123 }, jti: 'session-a' };

    beforeEach(() => {
      jest.useFakeTimers({ now });
    });

    afterEach(() => {
      jest.useRealTimers();
      jest.restoreAllMocks();
    });

    test('should revoke the session for 60 days', async () => {
      const expiresAt = new Date('2030-03-02T00:00:00.000Z');

      await logout(session);

      // @ts-ignore
      expect(prismaMock.revokedToken.upsert).toHaveBeenCalledWith({
        where: { jti: 'session-a' },
        create: { jti: 'session-a', expiresAt },
        update: { expiresAt },
      });
    });

    test('should delete expired revocations', async () => {
      await logout(session);

      expect(prismaMock.revokedToken.deleteMany).toHaveBeenCalledWith({
        where: { expiresAt: { lt: now } },
      });
    });

    test('should succeed when deleting expired revocations fails', async () => {
      const consoleError = jest.spyOn(console, 'error').mockImplementation(() => undefined);
      prismaMock.revokedToken.deleteMany.mockRejectedValue(new Error('database unavailable'));

      await expect(logout(session)).resolves.toBeUndefined();
      expect(consoleError).toHaveBeenCalledWith(
        'Failed to delete expired revoked tokens:',
        'database unavailable',
      );
    });

    test('should fail when the revocation cannot be saved', async () => {
      prismaMock.revokedToken.upsert.mockRejectedValue(new Error('database unavailable'));

      await expect(logout(session)).rejects.toThrow('database unavailable');
    });
  });
});
