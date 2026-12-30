import { randomUUID } from 'crypto';

// Import before the routes: the auth middleware reads the secret when it loads.
process.env.JWT_SECRET = randomUUID();
