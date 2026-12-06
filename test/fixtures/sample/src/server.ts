import { generateKeyPairSync, createECDH, publicEncrypt, createHash, createHmac } from 'node:crypto';
import jwt from 'jsonwebtoken';

const ecdh = createECDH('prime256v1'); // expect: P1
const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 4096 }); // expect: P2
const sealed = publicEncrypt(publicKey, Buffer.from('secret')); // expect: P1
const kem = generateKeyPairSync('ml-kem-768'); // expect: OK
const mac = createHmac('sha256', 'k').update('x').digest('hex'); // expect: none
const h = createHash('sha256'); // expect: none
const legacy = createHash('md5'); // expect: P4
const token = jwt.sign({ sub: 1 }, publicKey, { algorithm: 'RS256' }); // expect: P3
const internal = jwt.sign({ sub: 1 }, 'secret', { algorithm: 'HS256' }); // expect: OK
// We used to call createECDH() here. expect: P1
const jwe = await new CompactEncrypt(data).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' }); // expect: P1
