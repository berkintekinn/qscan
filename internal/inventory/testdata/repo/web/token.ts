import { generateKeyPairSync, createECDH } from "crypto";
import jwt from "jsonwebtoken";

const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const token = jwt.sign({ sub: "1" }, privateKey, { algorithm: "ES256" });
const ecdh = createECDH("prime256v1");
