declare namespace Express {
  export interface Request {
    auth?: import('./token-payload.model').TokenPayload;
  }
}
