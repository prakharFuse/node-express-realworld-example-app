import { NextFunction, Request, Response, Router } from 'express';
import auth from './auth';
import {
  createUser,
  getCurrentUser,
  login,
  logout,
  logoutAll,
  updateUser,
} from './auth.service';

const router = Router();

/**
 * Create an user
 * @auth none
 * @route {POST} /users
 * @bodyparam user User
 * @returns user User
 */
router.post('/users', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const user = await createUser({ ...req.body.user, demo: false });
    res.status(201).json({ user });
  } catch (error) {
    next(error);
  }
});

/**
 * Login
 * @auth none
 * @route {POST} /users/login
 * @bodyparam user User
 * @returns user User
 */
router.post('/users/login', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const user = await login(req.body.user);
    res.json({ user });
  } catch (error) {
    next(error);
  }
});

/**
 * Logout the current session
 * @auth required
 * @route {POST} /users/logout
 */
router.post(
  '/users/logout',
  auth.required,
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      await logout(req.auth);
      res.sendStatus(204);
    } catch (error) {
      next(error);
    }
  },
);

/**
 * Logout every session of the current user
 * @auth required
 * @route {POST} /users/logout-all
 */
router.post(
  '/users/logout-all',
  auth.required,
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      await logoutAll(req.auth?.user?.id);
      res.sendStatus(204);
    } catch (error) {
      next(error);
    }
  },
);

/**
 * Get current user
 * @auth required
 * @route {GET} /user
 * @returns user User
 */
router.get('/user', auth.required, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const user = await getCurrentUser(req.auth?.user?.id, req.auth);
    res.json({ user });
  } catch (error) {
    next(error);
  }
});

/**
 * Update user
 * @auth required
 * @route {PUT} /user
 * @bodyparam user User
 * @returns user User
 */
router.put('/user', auth.required, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const user = await updateUser(req.body.user, req.auth?.user?.id, req.auth);
    res.json({ user });
  } catch (error) {
    next(error);
  }
});

export default router;
