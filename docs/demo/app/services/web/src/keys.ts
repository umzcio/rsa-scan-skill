import crypto from 'node:crypto';

export function webhookKeyPair() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
}
