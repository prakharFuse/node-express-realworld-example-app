import * as bcrypt from 'bcryptjs';
import { RegisterInput } from './register-input.model';
import prisma from '../../../prisma/prisma-client';
import HttpException from '../../models/http-exception.model';
import { RegisteredUser } from './registered-user.model';
import generateToken, { getTokenId, renewToken, TOKEN_LIFETIME_SECONDS } from './token.utils';
import { TokenPayload } from './token-payload.model';
import { User } from './user.model';

const checkUserUniqueness = async (email: string, username: string) => {
  const existingUserByEmail = await prisma.user.findUnique({
    where: {
      email,
    },
    select: {
      id: true,
    },
  });

  const existingUserByUsername = await prisma.user.findUnique({
    where: {
      username,
    },
    select: {
      id: true,
    },
  });

  if (existingUserByEmail || existingUserByUsername) {
    throw new HttpException(422, {
      errors: {
        ...(existingUserByEmail ? { email: ['has already been taken'] } : {}),
        ...(existingUserByUsername ? { username: ['has already been taken'] } : {}),
      },
    });
  }
};

export const createUser = async (input: RegisterInput): Promise<RegisteredUser> => {
  const email = input.email?.trim();
  const username = input.username?.trim();
  const password = input.password?.trim();
  const { image, bio, demo } = input;

  if (!email) {
    throw new HttpException(422, { errors: { email: ["can't be blank"] } });
  }

  if (!username) {
    throw new HttpException(422, { errors: { username: ["can't be blank"] } });
  }

  if (!password) {
    throw new HttpException(422, { errors: { password: ["can't be blank"] } });
  }

  await checkUserUniqueness(email, username);

  const hashedPassword = await bcrypt.hash(password, 10);

  const { tokenVersion, ...user } = await prisma.user.create({
    data: {
      username,
      email,
      password: hashedPassword,
      ...(image ? { image } : {}),
      ...(bio ? { bio } : {}),
      ...(demo ? { demo } : {}),
    },
    select: {
      id: true,
      email: true,
      username: true,
      bio: true,
      image: true,
      tokenVersion: true,
    },
  });

  return {
    ...user,
    token: generateToken(user.id, tokenVersion),
  };
};

export const login = async (userPayload: any) => {
  const email = userPayload.email?.trim();
  const password = userPayload.password?.trim();

  if (!email) {
    throw new HttpException(422, { errors: { email: ["can't be blank"] } });
  }

  if (!password) {
    throw new HttpException(422, { errors: { password: ["can't be blank"] } });
  }

  const user = await prisma.user.findUnique({
    where: {
      email,
    },
    select: {
      id: true,
      email: true,
      username: true,
      password: true,
      bio: true,
      image: true,
      tokenVersion: true,
    },
  });

  if (user) {
    const match = await bcrypt.compare(password, user.password);

    if (match) {
      return {
        email: user.email,
        username: user.username,
        bio: user.bio,
        image: user.image,
        token: generateToken(user.id, user.tokenVersion),
      };
    }
  }

  throw new HttpException(403, {
    errors: {
      'email or password': ['is invalid'],
    },
  });
};

export const getCurrentUser = async (id: number, token: TokenPayload) => {
  const user = (await prisma.user.findUnique({
    where: {
      id,
    },
    select: {
      id: true,
      email: true,
      username: true,
      bio: true,
      image: true,
    },
  })) as User;

  return {
    ...user,
    token: renewToken(token),
  };
};

export const updateUser = async (userPayload: any, id: number, token: TokenPayload) => {
  const { email, username, password, image, bio } = userPayload;
  let hashedPassword;

  if (password) {
    hashedPassword = await bcrypt.hash(password, 10);
  }

  const user = await prisma.user.update({
    where: {
      id: id,
    },
    data: {
      ...(email ? { email } : {}),
      ...(username ? { username } : {}),
      ...(password ? { password: hashedPassword } : {}),
      ...(image ? { image } : {}),
      ...(bio ? { bio } : {}),
    },
    select: {
      id: true,
      email: true,
      username: true,
      bio: true,
      image: true,
    },
  });

  return {
    ...user,
    token: renewToken(token),
  };
};

export const isTokenRevoked = async (token: TokenPayload): Promise<boolean> => {
  const [user, revokedToken] = await Promise.all([
    prisma.user.findUnique({
      where: {
        id: token.user?.id,
      },
      select: {
        tokenVersion: true,
      },
    }),
    prisma.revokedToken.findUnique({
      where: {
        jti: getTokenId(token),
      },
      select: {
        jti: true,
      },
    }),
  ]);

  return !user || (token.tokenVersion ?? 0) !== user.tokenVersion || !!revokedToken;
};

export const logout = async (token: TokenPayload): Promise<void> => {
  const jti = getTokenId(token);
  // Not the token's own `exp`: a renewed token of the same session can expire later.
  const expiresAt = new Date(Date.now() + TOKEN_LIFETIME_SECONDS * 1000);

  await prisma.revokedToken.upsert({
    where: {
      jti,
    },
    create: {
      jti,
      expiresAt,
    },
    update: {
      expiresAt,
    },
  });

  try {
    await prisma.revokedToken.deleteMany({
      where: {
        expiresAt: {
          lt: new Date(),
        },
      },
    });
  } catch (error) {
    console.error('Failed to delete expired revoked tokens:', error.message);
  }
};

export const logoutAll = async (id: number): Promise<void> => {
  await prisma.user.update({
    where: {
      id,
    },
    data: {
      tokenVersion: {
        increment: 1,
      },
    },
    select: {
      id: true,
    },
  });
};
