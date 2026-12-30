import crypto from 'node:crypto';
import { InvalidPasswordError, PasswordRequiredError } from './errors.js';
import { SIGN_TEXT } from './constants.js';

const CIPHER = 'aes-256-cbc';
const IV_LENGTH = 16;

function phpOpenSslKey(password) {
  const digest = crypto.createHash('sha1').update(String(password)).digest();
  const shortKey = digest.subarray(0, IV_LENGTH);
  const key = Buffer.alloc(32);
  shortKey.copy(key);
  return key;
}

export function decryptPhpOpenSsl(buffer, password) {
  if (!password) {
    throw new PasswordRequiredError('This archive is encrypted. Provide a password.');
  }

  if (buffer.length < IV_LENGTH) {
    throw new InvalidPasswordError('Encrypted chunk is too small to contain an IV.');
  }

  const iv = buffer.subarray(0, IV_LENGTH);
  const ciphertext = buffer.subarray(IV_LENGTH);
  const decipher = crypto.createDecipheriv(CIPHER, phpOpenSslKey(password), iv);

  try {
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new InvalidPasswordError('Could not decrypt archive data with the provided password.');
  }
}

export function validatePassword(encryptedSignature, password) {
  if (!encryptedSignature) {
    return true;
  }

  try {
    const decrypted = decryptPhpOpenSsl(Buffer.from(encryptedSignature, 'base64'), password);
    return decrypted.toString('utf8') === SIGN_TEXT;
  } catch {
    return false;
  }
}
