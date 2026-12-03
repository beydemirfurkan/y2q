import { createECDH, generateKeyPairSync, publicEncrypt } from "node:crypto";

export const pair = generateKeyPairSync("rsa", { modulusLength: 2048 });
export const ecdh = createECDH("prime256v1");

export function seal(key: string, data: Buffer) {
  return publicEncrypt(key, data);
}
