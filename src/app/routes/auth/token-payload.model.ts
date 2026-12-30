export interface TokenPayload {
  user?: {
    id?: number;
  };
  tokenVersion?: number;
  jti?: string;
  iat?: number;
  exp?: number;
}
