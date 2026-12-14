// Independent, bidirectional interoperability (v6/GCM, and v4/SEIPD v1 for
// the v4_compatible profile), with runtime dummy keys.
import * as pgp from 'openpgp';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import assert from 'node:assert/strict';
const directory = process.argv[2];
assert(directory, 'pass the private directory populated by outbound_interop');
const source = JSON.parse(await readFile(join(directory, 'rust.json'), 'utf8'));
const publicKey = await pgp.readKey({ armoredKey: source.public_key });
const privateKey = await pgp.decryptKey({ privateKey: await pgp.readPrivateKey({ armoredKey: source.secret_key }), passphrase: 'dummy-interop-passphrase' });
const data = new TextEncoder().encode(source.data);
const verified = await pgp.verify({ message: await pgp.createMessage({ binary: data }), signature: await pgp.readSignature({ armoredSignature: source.signature }), verificationKeys: publicKey });
await verified.signatures[0].verified;
for (const name of ['encrypted', 'signed_encrypted']) {
    const result = await pgp.decrypt({ message: await pgp.readMessage({ armoredMessage: source[name] }), decryptionKeys: privateKey, verificationKeys: publicKey, format: 'binary' });
    assert.deepEqual(result.data, data);
    if (name === 'signed_encrypted') await result.signatures[0].verified;
}
const config = { aeadProtect: true, preferredAEADAlgorithm: pgp.enums.aead.gcm, preferredHashAlgorithm: pgp.enums.hash.sha256 };
const signature = await pgp.sign({ message: await pgp.createMessage({ binary: data }), signingKeys: privateKey, detached: true, config });
const encrypted = await pgp.encrypt({ message: await pgp.createMessage({ binary: data }), encryptionKeys: publicKey, config });
const signed_encrypted = await pgp.encrypt({ message: await pgp.createMessage({ binary: data }), encryptionKeys: publicKey, signingKeys: privateKey, config });
// aeadProtect sends SEIPD v2 only to keys that advertise it: a v4_compatible
// key advertises SEIPD v1 only, so both directions must be SEIPD v1 there.
const seipd = publicKey.keyPacket.version === 4 ? 1 : 2;
for (const armoredMessage of [source.encrypted, source.signed_encrypted, encrypted, signed_encrypted]) {
    const message = await pgp.readMessage({ armoredMessage });
    const container = message.packets.filterByTag(pgp.enums.packet.symEncryptedIntegrityProtectedData);
    assert.equal(container.length, 1);
    assert.equal(container[0].version, seipd);
}
await writeFile(join(directory, 'js.json'), JSON.stringify({ signature, encrypted, signed_encrypted }), { mode: 0o600 });
