import jwt from "jsonwebtoken";

const PRIVATE_KEY = process.env.JWT_PRIVATE_KEY ?? "";

export function signSessionToken(userId: string): string {
  return jwt.sign({ sub: userId }, PRIVATE_KEY, { algorithm: "RS256" });
}
