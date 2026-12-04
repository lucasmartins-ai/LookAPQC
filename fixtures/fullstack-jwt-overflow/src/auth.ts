import jwt from "jsonwebtoken";

const JWT_ALG = "RS256";

export function issueSessionJwt(sub: string, privateKey: string): string {
  return jwt.sign({ sub }, privateKey, { algorithm: JWT_ALG, expiresIn: "15m" });
}
